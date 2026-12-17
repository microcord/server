//! Post-quantum end-to-end encrypted group DMs.
//!
//! An encrypted chat is a normal group DM (type 3) with `e2ee_ciphersuite` set.
//! Its members' devices form one MLS group (RFC 9420), by default with the X-Wing
//! (ML-KEM-768 + X25519) ciphersuite. The server is the delivery service: it keeps
//! device certificates and key packages, orders commits (the first for an epoch
//! wins), hands out welcomes, and proposes removals as the group's external sender
//! when someone leaves. It never holds a key that can read a message.
//!
//! The protocol is written up for client authors in docs/e2ee.md.

pub mod mls;

use base64::Engine;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use sqlx::{Postgres, Transaction};

use crate::bus::Target;
use crate::error::{ApiError, ApiResult};
use crate::state::State;
use mls::{DeviceIdentity, Proposal, Sender};

/// Protocol version, in `/microcord/e2ee/info` and READY.
pub const VERSION: u32 = 1;

pub struct Suite {
    pub id: u16,
    pub name: &'static str,
    pub post_quantum: bool,
}

/// Ciphersuites the server can serve: all sign with Ed25519 and hash with SHA-256.
pub const SUITES: &[Suite] = &[
    Suite { id: 0x0001, name: "MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519", post_quantum: false },
    Suite { id: 0x0003, name: "MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519", post_quantum: false },
    Suite { id: 0x004D, name: "MLS_256_XWING_CHACHA20POLY1305_SHA256_Ed25519", post_quantum: true },
];

fn suite_by_config(s: &str) -> Option<&'static Suite> {
    let s = s.trim();
    let n = if let Some(h) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u16::from_str_radix(h, 16).ok()
    } else {
        s.parse::<u16>().ok()
    };
    SUITES.iter().find(|x| x.name.eq_ignore_ascii_case(s) || Some(x.id) == n)
}

/// The ciphersuites a new channel may use, in the config's order.
pub fn allowed_suites(state: &State) -> Vec<&'static Suite> {
    let c = &state.cfg.e2ee;
    let mut out: Vec<&Suite> = vec![];
    for s in &c.ciphersuites {
        match suite_by_config(s) {
            Some(x) if !(c.require_post_quantum && !x.post_quantum) && !out.iter().any(|o| o.id == x.id) => out.push(x),
            Some(_) => {}
            None => tracing::warn!("e2ee.ciphersuites: unknown ciphersuite {s:?} ignored"),
        }
    }
    out
}

pub fn enabled(state: &State) -> bool {
    state.cfg.e2ee.enabled
}

/// `microcord_e2ee` on a channel object.
pub fn channel_json(channel_id: i64, ciphersuite: i32) -> Value {
    json!({
        "version": VERSION,
        "ciphersuite": ciphersuite,
        "group_id": b64(&mls::group_id(channel_id)),
    })
}

pub fn b64(b: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(b)
}

/// Decodes base64 (standard or URL-safe, padded or not).
pub fn unb64(field: &str, s: &str) -> ApiResult<Vec<u8>> {
    use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
    let s = s.trim();
    STANDARD
        .decode(s)
        .or_else(|_| STANDARD_NO_PAD.decode(s))
        .or_else(|_| URL_SAFE.decode(s))
        .or_else(|_| URL_SAFE_NO_PAD.decode(s))
        .map_err(|_| ApiError::field(field, "BASE_TYPE_BAD_DATA", "Invalid base64 data."))
}

pub fn bad(field: &str, why: &str) -> ApiError {
    ApiError::field(field, "MICROCORD_E2EE_INVALID", why.to_string())
}

/// The server's external sender: its seed is configured, or derived from the
/// token secret so every node agrees.
pub fn external_sender(state: &State) -> mls::ExternalSender {
    let c = &state.cfg.e2ee;
    let seed: [u8; 32] = hex_seed(&c.external_sender_seed).unwrap_or_else(|| {
        let mut h = Sha256::new();
        h.update(b"microcord e2ee external sender v1\0");
        h.update(state.cfg.security.token_secret.as_bytes());
        h.finalize().into()
    });
    mls::ExternalSender::from_seed(seed)
}

fn hex_seed(s: &str) -> Option<[u8; 32]> {
    let s = s.trim();
    if s.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(out)
}

// ---- Identity keys and device certificates ----

pub const IDENTITY_CONTEXT: &[u8] = b"microcord-e2ee-identity-v1";
pub const DEVICE_CONTEXT: &[u8] = b"microcord-e2ee-device-v1";
pub const ED25519_KEY_LEN: usize = 32;
pub const MLDSA65_KEY_LEN: usize = 1952;
pub const MLDSA65_SIG_LEN: usize = 3309;

/// What both identity keys sign to prove they're held: the context, the user id
/// and both public keys.
pub fn identity_message(user_id: i64, ed25519: &[u8], mldsa65: &[u8]) -> Vec<u8> {
    let mut m = IDENTITY_CONTEXT.to_vec();
    m.extend_from_slice(&(user_id as u64).to_be_bytes());
    m.extend_from_slice(ed25519);
    m.extend_from_slice(mldsa65);
    m
}

/// A device certificate: what both identity keys sign for each device.
pub fn device_message(user_id: i64, signature_key: &[u8], created_ms: i64) -> Vec<u8> {
    let mut m = DEVICE_CONTEXT.to_vec();
    m.extend_from_slice(&(user_id as u64).to_be_bytes());
    m.extend_from_slice(signature_key);
    m.extend_from_slice(&(created_ms as u64).to_be_bytes());
    m
}

pub fn verify_ed25519(public: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    use ed25519_dalek::Verifier;
    let (Ok(pk), Ok(sig)) = (<[u8; 32]>::try_from(public), <[u8; 64]>::try_from(sig)) else { return false };
    let Ok(key) = ed25519_dalek::VerifyingKey::from_bytes(&pk) else { return false };
    key.verify(msg, &ed25519_dalek::Signature::from_bytes(&sig)).is_ok()
}

/// ML-DSA-65 (FIPS 204), pure, with an empty context string.
pub fn verify_mldsa65(public: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    use ml_dsa::Verifier;
    let Ok(pk): Result<&ml_dsa::EncodedVerifyingKey<ml_dsa::MlDsa65>, _> = public.try_into() else { return false };
    let Ok(es): Result<&ml_dsa::EncodedSignature<ml_dsa::MlDsa65>, _> = sig.try_into() else { return false };
    let key = ml_dsa::VerifyingKey::<ml_dsa::MlDsa65>::decode(pk);
    let Some(sig) = ml_dsa::Signature::<ml_dsa::MlDsa65>::decode(es) else { return false };
    key.verify(msg, &sig).is_ok()
}

// ---- Database helpers ----

#[derive(sqlx::FromRow, Clone)]
pub struct DeviceRow {
    pub id: i64,
    pub user_id: i64,
    pub signature_key: Vec<u8>,
    pub name: String,
    pub created_ms: i64,
    pub ed25519_signature: Vec<u8>,
    pub mldsa65_signature: Vec<u8>,
}

pub const DEVICE_COLUMNS: &str = "id, user_id, signature_key, name, created_ms, ed25519_signature, mldsa65_signature";

impl DeviceRow {
    pub fn json(&self) -> Value {
        json!({
            "id": self.id.to_string(),
            "user_id": self.user_id.to_string(),
            "signature_key": b64(&self.signature_key),
            "name": self.name,
            "created_ms": self.created_ms.to_string(),
            "ed25519_signature": b64(&self.ed25519_signature),
            "mldsa65_signature": b64(&self.mldsa65_signature),
            "credential_identity": b64(&DeviceIdentity { user_id: self.user_id, device_id: self.id }.bytes()),
        })
    }
}

pub async fn devices_of(db: &sqlx::PgPool, users: &[i64]) -> sqlx::Result<Vec<DeviceRow>> {
    sqlx::query_as(&format!("SELECT {DEVICE_COLUMNS} FROM e2ee_devices WHERE user_id = ANY($1) ORDER BY id"))
        .bind(users)
        .fetch_all(db)
        .await
}

pub async fn device(db: &sqlx::PgPool, id: i64) -> sqlx::Result<Option<DeviceRow>> {
    sqlx::query_as(&format!("SELECT {DEVICE_COLUMNS} FROM e2ee_devices WHERE id = $1")).bind(id).fetch_optional(db).await
}

/// Users with at least one device, out of `users`.
pub async fn users_with_devices(db: &sqlx::PgPool, users: &[i64]) -> sqlx::Result<Vec<i64>> {
    sqlx::query_scalar("SELECT DISTINCT user_id FROM e2ee_devices WHERE user_id = ANY($1)").bind(users).fetch_all(db).await
}

/// Users who share an encrypted channel with `user_id`, and the user themself.
pub async fn peers(db: &sqlx::PgPool, user_id: i64) -> sqlx::Result<Vec<i64>> {
    let mut v: Vec<i64> = sqlx::query_scalar(
        "SELECT DISTINCT r2.user_id FROM channel_recipients r1 \
         JOIN channels c ON c.id = r1.channel_id AND c.e2ee_ciphersuite IS NOT NULL \
         JOIN channel_recipients r2 ON r2.channel_id = r1.channel_id WHERE r1.user_id = $1",
    )
    .bind(user_id)
    .fetch_all(db)
    .await?;
    if !v.contains(&user_id) {
        v.push(user_id);
    }
    Ok(v)
}

pub struct Group {
    pub epoch: i64,
    pub leaves: Vec<i64>,
}

/// Locks a channel's group row for the rest of the transaction, making it first if needed.
pub async fn lock_group(tx: &mut Transaction<'_, Postgres>, channel_id: i64) -> sqlx::Result<Group> {
    sqlx::query("INSERT INTO e2ee_groups (channel_id) VALUES ($1) ON CONFLICT DO NOTHING").bind(channel_id).execute(&mut **tx).await?;
    let (epoch, leaves): (i64, Vec<i64>) =
        sqlx::query_as("SELECT epoch, leaves FROM e2ee_groups WHERE channel_id = $1 FOR UPDATE").bind(channel_id).fetch_one(&mut **tx).await?;
    Ok(Group { epoch, leaves })
}

pub async fn current_epoch(db: &sqlx::PgPool, channel_id: i64) -> sqlx::Result<i64> {
    Ok(sqlx::query_scalar("SELECT epoch FROM e2ee_groups WHERE channel_id = $1").bind(channel_id).fetch_optional(db).await?.unwrap_or(0))
}

fn handshake_json(id: i64, channel_id: i64, epoch: i64, kind: i16, sender_device: Option<i64>, data: &[u8]) -> Value {
    json!({
        "id": id.to_string(),
        "channel_id": channel_id.to_string(),
        "epoch": epoch,
        "kind": if kind == 1 { "commit" } else { "proposal" },
        "sender_device_id": sender_device.map(|d| d.to_string()),
        "data": b64(data),
    })
}

pub async fn recipients(db: &sqlx::PgPool, channel_id: i64) -> sqlx::Result<Vec<i64>> {
    crate::db::recipients(db, channel_id).await
}

/// Proposes removing every leaf held by one of `devices`, as the group's external
/// sender, unless that is already proposed in this epoch. `notify` are the users
/// told about it (usually who stays in the channel).
pub async fn propose_removals(state: &State, channel_id: i64, devices: &[i64], notify: &[i64]) -> ApiResult<()> {
    if devices.is_empty() {
        return Ok(());
    }
    let sender = external_sender(state);
    let mut tx = state.db.begin().await?;
    let g = lock_group(&mut tx, channel_id).await?;
    let pending: Vec<i32> = sqlx::query_scalar("SELECT leaf FROM e2ee_handshakes WHERE channel_id = $1 AND kind = 2 AND epoch = $2 AND leaf IS NOT NULL")
        .bind(channel_id)
        .bind(g.epoch)
        .fetch_all(&mut *tx)
        .await?;
    let mut made = vec![];
    for (i, d) in g.leaves.iter().enumerate() {
        if *d == 0 || !devices.contains(d) || pending.contains(&(i as i32)) {
            continue;
        }
        let (msg, r) = sender.remove(&mls::group_id(channel_id), g.epoch as u64, i as u32);
        let id = state.next_id();
        sqlx::query("INSERT INTO e2ee_handshakes (id, channel_id, epoch, kind, data, proposal_ref, leaf) VALUES ($1, $2, $3, 2, $4, $5, $6)")
            .bind(id)
            .bind(channel_id)
            .bind(g.epoch)
            .bind(&msg)
            .bind(&r)
            .bind(i as i32)
            .execute(&mut *tx)
            .await?;
        made.push(handshake_json(id, channel_id, g.epoch, 2, None, &msg));
    }
    tx.commit().await?;
    for h in made {
        state.dispatch(Target::Users(notify.to_vec()), "MICROCORD_E2EE_HANDSHAKE_CREATE", h);
    }
    Ok(())
}

/// After `user_id` left or was removed: propose removing all their devices.
pub async fn on_recipient_removed(state: &State, channel_id: i64, user_id: i64) -> ApiResult<()> {
    let devices: Vec<i64> = sqlx::query_scalar("SELECT id FROM e2ee_devices WHERE user_id = $1").bind(user_id).fetch_all(&state.db).await?;
    let notify = recipients(&state.db, channel_id).await?;
    propose_removals(state, channel_id, &devices, &notify).await
}

/// Codes in the error bodies of /microcord/e2ee/ (outside Discord's ranges).
pub mod code {
    /// The commit was for an old epoch; the body has the current `epoch`.
    pub const WRONG_EPOCH: u32 = 900_001;
    /// The channel isn't end-to-end encrypted.
    pub const NOT_ENCRYPTED: u32 = 900_002;
    /// End-to-end encryption is turned off on this server.
    pub const DISABLED: u32 = 900_003;
    /// The device isn't yours.
    pub const UNKNOWN_DEVICE: u32 = 900_004;
    /// Too many devices.
    pub const MAX_DEVICES: u32 = 900_005;
    /// No identity key uploaded yet.
    pub const NO_IDENTITY: u32 = 900_006;
    /// A plain message was sent into an encrypted channel.
    pub const PLAINTEXT_REFUSED: u32 = 900_007;
}

pub struct CommitResult {
    pub id: i64,
    pub epoch: i64,
}

pub enum CommitError {
    Api(ApiError),
    WrongEpoch(i64),
}

impl From<ApiError> for CommitError {
    fn from(e: ApiError) -> Self {
        Self::Api(e)
    }
}

impl From<sqlx::Error> for CommitError {
    fn from(e: sqlx::Error) -> Self {
        Self::Api(e.into())
    }
}

/// Checks a commit against the server's view of the group and, if it's the
/// first for its epoch, records it and hands out its welcome.
#[allow(clippy::too_many_arguments)]
pub async fn submit_commit(
    state: &State,
    me: i64,
    channel_id: i64,
    ciphersuite: i32,
    device_id: i64,
    commit_bytes: &[u8],
    welcome: Option<&[u8]>,
    group_info: &[u8],
) -> Result<CommitResult, CommitError> {
    let gid = mls::group_id(channel_id);
    let commit = mls::parse_commit(commit_bytes).map_err(|e| bad("commit", e))?;
    if commit.group_id != gid {
        return Err(bad("commit", "commit is for another group").into());
    }
    let info = mls::parse_group_info(group_info).map_err(|e| bad("group_info", e))?;
    if info.group_id != gid || info.epoch != commit.epoch + 1 || info.ciphersuite as i32 != ciphersuite {
        return Err(bad("group_info", "group info must be for this group, its ciphersuite and the epoch the commit makes").into());
    }
    let server_key = external_sender(state).public_key();
    if info.external_senders.first().map(|k| k.as_slice()) != Some(&server_key[..]) {
        return Err(bad("group_info", "the server must be the group's first external sender").into());
    }
    if let Some(w) = welcome {
        if mls::wire_format(w).map_err(|e| bad("welcome", e))? != mls::WIRE_WELCOME {
            return Err(bad("welcome", "not an MLS welcome").into());
        }
    }

    let recipients = recipients(&state.db, channel_id).await?;
    let devices = devices_of(&state.db, &recipients).await?;
    let me_dev = devices.iter().find(|d| d.id == device_id && d.user_id == me).cloned().ok_or_else(|| bad("device_id", "Unknown device."))?;

    let mut tx = state.db.begin().await?;
    let g = lock_group(&mut tx, channel_id).await?;
    if commit.epoch as i64 != g.epoch {
        return Err(CommitError::WrongEpoch(g.epoch));
    }
    let pending: Vec<(Vec<u8>, i32)> =
        sqlx::query_as("SELECT proposal_ref, COALESCE(leaf, -1) FROM e2ee_handshakes WHERE channel_id = $1 AND kind = 2 AND epoch = $2")
            .bind(channel_id)
            .bind(g.epoch)
            .fetch_all(&mut *tx)
            .await?;

    let mut leaves = g.leaves.clone();
    // The committer: a member in their own leaf, or a device joining from outside.
    match commit.sender {
        Sender::Member(i) => {
            if g.epoch == 0 && leaves.iter().all(|d| *d == 0) {
                if i != 0 {
                    return Err(bad("commit", "the first commit must come from leaf 0").into());
                }
                leaves = vec![device_id];
            } else if leaves.get(i as usize) != Some(&device_id) {
                return Err(bad("commit", "the commit's sender isn't this device's leaf").into());
            }
        }
        Sender::NewMemberCommit => {
            if g.epoch == 0 {
                return Err(bad("commit", "nobody has made the group yet").into());
            }
        }
    }
    if let Some(l) = &commit.path_leaf {
        if l.identity != (DeviceIdentity { user_id: me, device_id }) || l.signature_key != me_dev.signature_key {
            return Err(bad("commit", "the update path's leaf must be this device, with its registered key").into());
        }
    } else if commit.sender == Sender::NewMemberCommit {
        return Err(bad("commit", "an external commit needs an update path").into());
    }

    let valid = |d: i64| devices.iter().any(|x| x.id == d);
    let owner = |d: i64| devices.iter().find(|x| x.id == d).map(|x| x.user_id);
    let mut removes: Vec<u32> = vec![];
    let mut adds: Vec<i64> = vec![];
    let mut used_refs = 0usize;
    for p in &commit.proposals {
        match p {
            Proposal::Ref(r) => match pending.iter().find(|(pr, _)| pr == r) {
                Some((_, leaf)) => {
                    removes.push(*leaf as u32);
                    used_refs += 1;
                }
                None => return Err(bad("commit", "the commit refers to a proposal the server didn't make").into()),
            },
            Proposal::Remove(l) => {
                let d = *leaves.get(*l as usize).filter(|d| **d != 0).ok_or_else(|| bad("commit", "removes a blank leaf"))?;
                // A device may drop itself or its user's other devices, and anyone may
                // drop a device that's gone or whose user left. Removing someone who
                // is still in the channel goes through the recipients route.
                if valid(d) && owner(d) != Some(me) {
                    return Err(bad("commit", "only the server proposes removing someone still in the channel").into());
                }
                removes.push(*l);
            }
            Proposal::Add { identity, signature_key, ciphersuite: cs } => {
                if *cs as i32 != ciphersuite {
                    return Err(bad("commit", "an added key package uses another ciphersuite").into());
                }
                let dev = devices
                    .iter()
                    .find(|x| x.id == identity.device_id && x.user_id == identity.user_id)
                    .ok_or_else(|| bad("commit", "adds a device that isn't one of the channel's members'"))?;
                if &dev.signature_key != signature_key {
                    return Err(bad("commit", "an added key package doesn't use its device's registered key").into());
                }
                adds.push(dev.id);
            }
            Proposal::ExternalInit if commit.sender == Sender::NewMemberCommit => {}
            Proposal::Update => return Err(bad("commit", "update proposals aren't accepted").into()),
            Proposal::ExternalInit => return Err(bad("commit", "external init only goes in an external commit").into()),
            Proposal::PreSharedKey | Proposal::ReInit | Proposal::GroupContextExtensions => {
                return Err(bad("commit", "pre-shared key, reinit and group context extension proposals aren't accepted").into())
            }
        }
    }
    if used_refs != pending.len() {
        return Err(bad("commit", "the commit must include every removal the server proposed in this epoch").into());
    }
    // Apply in RFC 9420 order: removes, then adds, then an external joiner.
    for l in &removes {
        if let Some(d) = leaves.get_mut(*l as usize) {
            *d = 0;
        }
    }
    for d in &adds {
        if leaves.contains(d) {
            return Err(bad("commit", "adds a device that is already in the group").into());
        }
        mls::place(&mut leaves, *d);
    }
    if commit.sender == Sender::NewMemberCommit {
        if leaves.contains(&device_id) {
            return Err(bad("commit", "this device is already in the group; remove its old leaf in the same commit").into());
        }
        mls::place(&mut leaves, device_id);
    }
    mls::truncate(&mut leaves);
    if !adds.is_empty() && welcome.is_none() {
        return Err(bad("welcome", "a commit that adds devices needs a welcome").into());
    }

    let new_epoch = g.epoch + 1;
    let id = state.next_id();
    sqlx::query("UPDATE e2ee_groups SET epoch = $2, leaves = $3, group_info = $4, updated_at = now() WHERE channel_id = $1")
        .bind(channel_id)
        .bind(new_epoch)
        .bind(&leaves)
        .bind(group_info)
        .execute(&mut *tx)
        .await?;
    sqlx::query("INSERT INTO e2ee_handshakes (id, channel_id, epoch, kind, sender_device, data) VALUES ($1, $2, $3, 1, $4, $5)")
        .bind(id)
        .bind(channel_id)
        .bind(g.epoch)
        .bind(device_id)
        .bind(commit_bytes)
        .execute(&mut *tx)
        .await?;
    let mut welcomes = vec![];
    if let Some(w) = welcome {
        for d in &adds {
            let wid = state.next_id();
            sqlx::query("INSERT INTO e2ee_welcomes (id, device_id, channel_id, epoch, data) VALUES ($1, $2, $3, $4, $5)")
                .bind(wid)
                .bind(d)
                .bind(channel_id)
                .bind(new_epoch)
                .bind(w)
                .execute(&mut *tx)
                .await?;
            welcomes.push((wid, *d));
        }
    }
    let days = state.cfg.e2ee.handshake_retention_days;
    if days > 0 {
        sqlx::query("DELETE FROM e2ee_handshakes WHERE channel_id = $1 AND created_at < now() - make_interval(days => $2)")
            .bind(channel_id)
            .bind(days as i32)
            .execute(&mut *tx)
            .await?;
    }
    tx.commit().await?;

    state.dispatch(
        Target::Users(recipients.clone()),
        "MICROCORD_E2EE_HANDSHAKE_CREATE",
        handshake_json(id, channel_id, g.epoch, 1, Some(device_id), commit_bytes),
    );
    if let Some(w) = welcome {
        for (wid, d) in welcomes {
            if let Some(u) = owner(d) {
                state.dispatch(Target::User(u), "MICROCORD_E2EE_WELCOME_CREATE", welcome_json(wid, d, channel_id, new_epoch, w));
            }
        }
    }
    Ok(CommitResult { id, epoch: new_epoch })
}

pub fn welcome_json(id: i64, device_id: i64, channel_id: i64, epoch: i64, data: &[u8]) -> Value {
    json!({
        "id": id.to_string(),
        "device_id": device_id.to_string(),
        "channel_id": channel_id.to_string(),
        "epoch": epoch,
        "data": b64(data),
    })
}

/// Checks an encrypted message body for a channel and returns what goes in the
/// message's `microcord_e2ee` field.
pub async fn check_ciphertext(state: &State, channel_id: i64, raw: &str) -> ApiResult<Value> {
    let field = "microcord_e2ee.ciphertext";
    let data = unb64(field, raw)?;
    if data.len() > state.cfg.e2ee.ciphertext_max_bytes {
        return Err(bad(field, "Encrypted message is too large."));
    }
    let h = mls::parse_private(&data).map_err(|e| bad(field, e))?;
    if h.group_id != mls::group_id(channel_id) || h.content_type != 1 {
        return Err(bad(field, "must be an MLS application message for this channel's group"));
    }
    let epoch = current_epoch(&state.db, channel_id).await?;
    if epoch == 0 {
        return Err(bad(field, "the channel's group hasn't been made yet"));
    }
    if h.epoch as i64 > epoch || (h.epoch as i64) < epoch - 3 {
        return Err(bad(field, "the message is for an epoch too far from the group's current one"));
    }
    Ok(json!({ "version": VERSION, "epoch": h.epoch, "ciphertext": b64(&data) }))
}

/// `microcord_e2ee` in READY, for sessions that opted in.
pub async fn ready_block(state: &State, user_id: i64) -> Value {
    let devices = devices_of(&state.db, &[user_id]).await.unwrap_or_default();
    let ids: Vec<i64> = devices.iter().map(|d| d.id).collect();
    let welcomes: i64 =
        sqlx::query_scalar("SELECT count(*) FROM e2ee_welcomes WHERE device_id = ANY($1)").bind(&ids).fetch_one(&state.db).await.unwrap_or(0);
    let counts: Vec<(i64, i64)> = sqlx::query_as(
        "SELECT device_id, count(*) FROM e2ee_key_packages WHERE device_id = ANY($1) AND NOT last_resort GROUP BY device_id",
    )
    .bind(&ids)
    .fetch_all(&state.db)
    .await
    .unwrap_or_default();
    let has_identity: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM e2ee_identities WHERE user_id = $1)").bind(user_id).fetch_one(&state.db).await.unwrap_or(false);
    let kp: serde_json::Map<String, Value> =
        ids.iter().map(|d| (d.to_string(), json!(counts.iter().find(|c| c.0 == *d).map(|c| c.1).unwrap_or(0)))).collect();
    json!({
        "version": VERSION,
        "has_identity": has_identity,
        "devices": devices.iter().map(|d| d.json()).collect::<Vec<_>>(),
        "pending_welcomes": welcomes,
        "key_package_counts": kp,
    })
}

/// Tells a user's peers (and the user) that their devices changed.
pub async fn devices_changed(state: &State, user_id: i64) {
    let devices = devices_of(&state.db, &[user_id]).await.unwrap_or_default();
    let peers = peers(&state.db, user_id).await.unwrap_or_else(|_| vec![user_id]);
    state.dispatch(
        Target::Users(peers),
        "MICROCORD_E2EE_DEVICES_UPDATE",
        json!({ "user_id": user_id.to_string(), "devices": devices.iter().map(|d| d.json()).collect::<Vec<_>>() }),
    );
}

/// The `microcord_e2ee` object a client sends to make an encrypted channel.
pub fn requested_suite(state: &State, v: &Value) -> ApiResult<i32> {
    if !enabled(state) {
        return Err(ApiError::coded(axum::http::StatusCode::BAD_REQUEST, code::DISABLED, "End-to-end encryption is turned off on this server."));
    }
    let allowed = allowed_suites(state);
    let cs = match v.get("ciphersuite") {
        None | Some(Value::Null) => allowed.first().map(|s| s.id).ok_or_else(|| bad("microcord_e2ee.ciphersuite", "No ciphersuite is allowed."))?,
        Some(Value::Number(n)) => n.as_u64().and_then(|n| u16::try_from(n).ok()).ok_or_else(|| bad("microcord_e2ee.ciphersuite", "Unknown ciphersuite."))?,
        Some(Value::String(s)) => suite_by_config(s).map(|s| s.id).ok_or_else(|| bad("microcord_e2ee.ciphersuite", "Unknown ciphersuite."))?,
        _ => return Err(bad("microcord_e2ee.ciphersuite", "Unknown ciphersuite.")),
    };
    if !allowed.iter().any(|s| s.id == cs) {
        return Err(bad("microcord_e2ee.ciphersuite", "This server doesn't allow that ciphersuite."));
    }
    Ok(cs as i32)
}

/// Refuses a list of users if any has no encryption device.
pub async fn require_devices(state: &State, field: &str, users: &[i64]) -> ApiResult<()> {
    let with = users_with_devices(&state.db, users).await?;
    if let Some(u) = users.iter().find(|u| !with.contains(u)) {
        return Err(ApiError::field(field, "MICROCORD_E2EE_NO_DEVICES", format!("User {u} has no end-to-end encryption devices.")));
    }
    Ok(())
}

/// The name every encrypted attachment is stored and shown under.
pub const ATTACHMENT_NAME: &str = "encrypted.bin";

/// What an encrypted message adds to a normal one.
pub struct Prepared {
    /// Goes into the message's `extra` (so its JSON gets `microcord_e2ee`).
    pub extra: Value,
    /// Plain mention ids the client chose to send, for pings and badges.
    pub mentions: Vec<i64>,
}

/// The parts of a message body that would be plain text.
pub struct PlainParts {
    pub content: bool,
    pub embeds: bool,
    pub stickers: bool,
    pub poll: bool,
    pub components: bool,
    pub tts: bool,
}

impl PlainParts {
    fn any(&self) -> bool {
        self.content || self.embeds || self.stickers || self.poll || self.components || self.tts
    }
}

fn plaintext_refused() -> ApiError {
    ApiError::coded(
        axum::http::StatusCode::FORBIDDEN,
        code::PLAINTEXT_REFUSED,
        "This chat is end-to-end encrypted. Send messages from a client that supports Microcord encryption.",
    )
}

fn not_encrypted() -> ApiError {
    ApiError::field("microcord_e2ee", "MICROCORD_E2EE_NOT_ENCRYPTED", "This channel isn't end-to-end encrypted.")
}

/// Checks a new message for a channel. `Ok(None)` means it's a plain message
/// that may go through as usual.
pub async fn prepare_message(
    state: &State,
    ch: &crate::models::ChannelRow,
    recipients: &[i64],
    field: Option<&Value>,
    plain: PlainParts,
) -> ApiResult<Option<Prepared>> {
    let field = field.filter(|v| !v.is_null());
    if ch.e2ee_ciphersuite.is_none() {
        return match field {
            Some(_) => Err(not_encrypted()),
            None => Ok(None),
        };
    }
    let Some(f) = field else {
        return if state.cfg.e2ee.refuse_plaintext { Err(plaintext_refused()) } else { Ok(None) };
    };
    if plain.any() {
        return Err(ApiError::field(
            "content",
            "MICROCORD_E2EE_PLAINTEXT",
            "An encrypted message carries everything in its ciphertext; leave content, embeds, stickers, polls, components and tts out.",
        ));
    }
    let raw = f.get("ciphertext").and_then(|v| v.as_str()).ok_or_else(|| bad("microcord_e2ee.ciphertext", "This field is required"))?;
    let body = check_ciphertext(state, ch.id, raw).await?;
    let mut mentions = vec![];
    if state.cfg.e2ee.plaintext_mentions {
        if let Some(list) = f.get("mentions").and_then(|v| v.as_array()) {
            for (i, m) in list.iter().take(100).enumerate() {
                if let Some(id) = crate::api::json_id(&format!("microcord_e2ee.mentions.{i}"), m)? {
                    if recipients.contains(&id) && !mentions.contains(&id) {
                        mentions.push(id);
                    }
                }
            }
        }
    }
    Ok(Some(Prepared { extra: json!({ "microcord_e2ee": body }), mentions }))
}

/// Checks an edit. `Ok(None)` means it isn't an encrypted edit.
pub async fn prepare_edit(
    state: &State,
    ch: &crate::models::ChannelRow,
    recipients: &[i64],
    field: Option<&Value>,
    plain_content: bool,
) -> ApiResult<Option<Prepared>> {
    let field = field.filter(|v| !v.is_null());
    if ch.e2ee_ciphersuite.is_none() {
        return match field {
            Some(_) => Err(not_encrypted()),
            None => Ok(None),
        };
    }
    if plain_content && state.cfg.e2ee.refuse_plaintext {
        return Err(plaintext_refused());
    }
    match field {
        Some(_) => {
            let parts = PlainParts { content: plain_content, embeds: false, stickers: false, poll: false, components: false, tts: false };
            prepare_message(state, ch, recipients, field, parts).await
        }
        None => Ok(None),
    }
}
