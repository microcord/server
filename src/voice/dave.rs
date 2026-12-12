//! DAVE: Discord's end-to-end encryption for voice and video.
//!
//! Clients encrypt media themselves, with keys from an MLS group (RFC 9420)
//! whose group id is the channel id. The voice server never sees those keys. It
//! is the group's delivery service:
//!
//! - it hands every client its own "external sender" key (opcode 25),
//! - it proposes adding a client when that client's key package arrives (26 → 27)
//!   and removing a member when it leaves,
//! - it takes the first valid commit of each epoch (28) and forwards it to the
//!   members (29) and its welcome to the newcomers (30),
//! - and it tells everyone when to switch keys (23 → 22).
//!
//! A room runs protocol version 1 while every client in it supports DAVE and
//! falls back to version 0 (transport encryption only) when one doesn't. The
//! wire formats follow the DAVE protocol whitepaper's "Voice Gateway Opcodes".

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use p256::ecdsa::signature::{Signer, Verifier};
use p256::ecdsa::{Signature, SigningKey, VerifyingKey};
use serde_json::json;
use sha2::{Digest, Sha256};

use super::{Peer, VoiceServer};

/// The DAVE protocol version this server offers.
pub const VERSION: u16 = 1;
/// DHKEMP256_AES128GCM_SHA256_P256, the MLS ciphersuite of DAVE version 1.
const CIPHERSUITE: u16 = 2;
/// How long clients get to report that they're ready before a transition runs anyway.
const TRANSITION_TIMEOUT: Duration = Duration::from_secs(3);

pub mod op {
    pub const PREPARE_TRANSITION: u64 = 21;
    pub const EXECUTE_TRANSITION: u64 = 22;
    pub const READY_FOR_TRANSITION: u64 = 23;
    pub const PREPARE_EPOCH: u64 = 24;
    pub const EXTERNAL_SENDER: u8 = 25;
    pub const KEY_PACKAGE: u8 = 26;
    pub const PROPOSALS: u8 = 27;
    pub const COMMIT_WELCOME: u8 = 28;
    pub const ANNOUNCE_COMMIT: u8 = 29;
    pub const WELCOME: u8 = 30;
    pub const INVALID_COMMIT_WELCOME: u64 = 31;
}

// ---- TLS presentation language (RFC 9420 section 2.1) ----

fn put_varint(out: &mut Vec<u8>, n: usize) {
    if n < 1 << 6 {
        out.push(n as u8);
    } else if n < 1 << 14 {
        out.extend_from_slice(&(0x4000 | n as u16).to_be_bytes());
    } else {
        out.extend_from_slice(&(0x8000_0000 | n as u32).to_be_bytes());
    }
}

fn put_vec(out: &mut Vec<u8>, b: &[u8]) {
    put_varint(out, b.len());
    out.extend_from_slice(b);
}

type Res<T> = Result<T, &'static str>;

struct Reader<'a> {
    b: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(b: &'a [u8]) -> Self {
        Self { b, pos: 0 }
    }
    fn take(&mut self, n: usize) -> Res<&'a [u8]> {
        let end = self.pos.checked_add(n).filter(|e| *e <= self.b.len()).ok_or("truncated")?;
        let s = &self.b[self.pos..end];
        self.pos = end;
        Ok(s)
    }
    fn u8(&mut self) -> Res<u8> {
        Ok(self.take(1)?[0])
    }
    fn u16(&mut self) -> Res<u16> {
        Ok(u16::from_be_bytes(self.take(2)?.try_into().unwrap()))
    }
    fn u32(&mut self) -> Res<u32> {
        Ok(u32::from_be_bytes(self.take(4)?.try_into().unwrap()))
    }
    fn u64(&mut self) -> Res<u64> {
        Ok(u64::from_be_bytes(self.take(8)?.try_into().unwrap()))
    }
    fn varint(&mut self) -> Res<usize> {
        let first = self.u8()?;
        Ok(match first >> 6 {
            0 => (first & 0x3f) as usize,
            1 => ((first as usize & 0x3f) << 8) | self.u8()? as usize,
            2 => {
                let rest = self.take(3)?;
                ((first as usize & 0x3f) << 24) | (rest[0] as usize) << 16 | (rest[1] as usize) << 8 | rest[2] as usize
            }
            _ => return Err("bad length"),
        })
    }
    fn vec(&mut self) -> Res<&'a [u8]> {
        let n = self.varint()?;
        self.take(n)
    }
    fn done(&self) -> bool {
        self.pos == self.b.len()
    }
}

/// `SignWithLabel` input: the label and the content, each as a vector.
fn sign_content(label: &str, content: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(content.len() + 40);
    put_vec(&mut v, format!("MLS 1.0 {label}").as_bytes());
    put_vec(&mut v, content);
    v
}

fn verify(public: &[u8], label: &str, content: &[u8], sig: &[u8]) -> bool {
    let (Ok(key), Ok(sig)) = (VerifyingKey::from_sec1_bytes(public), Signature::from_der(sig)) else { return false };
    key.verify(&sign_content(label, content), &sig).is_ok()
}

/// Skips a LeafNode, returning (signature key, basic credential identity).
fn leaf_node<'a>(r: &mut Reader<'a>) -> Res<(&'a [u8], &'a [u8])> {
    r.vec()?; // encryption key
    let sig_key = r.vec()?;
    if r.u16()? != 1 {
        return Err("only basic credentials are allowed");
    }
    let identity = r.vec()?;
    for _ in 0..5 {
        r.vec()?; // capabilities: versions, ciphersuites, extensions, proposals, credentials
    }
    match r.u8()? {
        1 => {
            r.u64()?;
            r.u64()?;
        }
        2 => {}
        3 => {
            r.vec()?;
        }
        _ => return Err("bad leaf node source"),
    }
    r.vec()?; // extensions
    r.vec()?; // signature
    Ok((sig_key, identity))
}

/// A client's key package, checked: it's for this user and correctly signed.
pub struct KeyPackage {
    /// The KeyPackage structure, as an Add proposal carries it.
    pub body: Vec<u8>,
}

pub fn parse_key_package(msg: &[u8], user_id: i64) -> Res<KeyPackage> {
    let mut r = Reader::new(msg);
    // Either an MLSMessage (version 1, wire format 5) or, as some clients send
    // it, the bare KeyPackage (version 1, then the ciphersuite).
    if msg.get(..4) == Some(&[0, 1, 0, 5]) {
        r.take(4)?;
    }
    let start = r.pos;
    if r.u16()? != 1 || r.u16()? != CIPHERSUITE {
        return Err("wrong MLS version or ciphersuite");
    }
    r.vec()?; // init key
    let leaf_start = r.pos;
    let mut lr = Reader::new(&msg[leaf_start..]);
    // The lifetime is read separately so it can be checked.
    lr.vec()?;
    let sig_key = lr.vec()?;
    if lr.u16()? != 1 {
        return Err("only basic credentials are allowed");
    }
    let identity = lr.vec()?;
    for _ in 0..5 {
        lr.vec()?;
    }
    if lr.u8()? != 1 {
        return Err("key package leaf must come from a key package");
    }
    let (not_before, not_after) = (lr.u64()?, lr.u64()?);
    lr.vec()?;
    lr.vec()?;
    r.pos = leaf_start + lr.pos;
    r.vec()?; // key package extensions
    let tbs_end = r.pos;
    let sig = r.vec()?;
    if !r.done() {
        return Err("trailing bytes after key package");
    }
    if identity != (user_id as u64).to_be_bytes() {
        return Err("key package is for another user");
    }
    if not_before != 0 || not_after != u64::MAX {
        return Err("key package lifetime must be unlimited");
    }
    if !verify(sig_key, "KeyPackageTBS", &msg[start..tbs_end], sig) {
        return Err("key package signature is invalid");
    }
    Ok(KeyPackage { body: msg[start..].to_vec() })
}

/// The parts of a commit the server checks.
pub struct Commit {
    pub group_id: Vec<u8>,
    pub epoch: u64,
    pub sender_leaf: u32,
    pub refs: Vec<Vec<u8>>,
    pub inline: bool,
    /// Length of the commit message; a Welcome may follow it.
    pub len: usize,
}

pub fn parse_commit(msg: &[u8]) -> Res<Commit> {
    let mut r = Reader::new(msg);
    if r.u16()? != 1 || r.u16()? != 1 {
        return Err("commit must be an MLS public message");
    }
    let group_id = r.vec()?.to_vec();
    let epoch = r.u64()?;
    if r.u8()? != 1 {
        return Err("commit must come from a member");
    }
    let sender_leaf = r.u32()?;
    r.vec()?; // authenticated data
    if r.u8()? != 3 {
        return Err("not a commit");
    }
    let mut refs = vec![];
    let mut inline = false;
    let mut pr = Reader::new(r.vec()?);
    while !pr.done() {
        match pr.u8()? {
            2 => refs.push(pr.vec()?.to_vec()),
            _ => {
                inline = true;
                break;
            }
        }
    }
    match r.u8()? {
        0 => {}
        1 => {
            leaf_node(&mut r)?;
            r.vec()?; // path nodes
        }
        _ => return Err("bad optional"),
    }
    r.vec()?; // signature
    r.vec()?; // confirmation tag
    r.vec()?; // membership tag
    Ok(Commit { group_id, epoch, sender_leaf, refs, inline, len: r.pos })
}

/// The server's MLS identity, the same for every room it serves.
pub struct ExternalSender {
    key: SigningKey,
    /// The ExternalSender structure clients put into their group.
    pub package: Vec<u8>,
}

impl ExternalSender {
    pub fn new() -> Self {
        let key = SigningKey::random(&mut rand::rngs::OsRng);
        let public = key.verifying_key().to_encoded_point(false);
        let mut package = vec![];
        put_vec(&mut package, public.as_bytes());
        package.extend_from_slice(&1u16.to_be_bytes());
        put_vec(&mut package, &0u64.to_be_bytes());
        Self { key, package }
    }

    /// An external proposal (an MLSMessage) and its proposal reference.
    fn proposal(&self, group_id: &[u8], epoch: u64, proposal: &[u8]) -> (Vec<u8>, Vec<u8>) {
        let mut content = vec![];
        put_vec(&mut content, group_id);
        content.extend_from_slice(&epoch.to_be_bytes());
        content.push(2); // sender: external
        content.extend_from_slice(&0u32.to_be_bytes()); // the only external sender
        put_vec(&mut content, &[]); // authenticated data
        content.push(2); // content type: proposal
        content.extend_from_slice(proposal);
        let mut tbs = vec![0, 1, 0, 1]; // mls10, public message
        tbs.extend_from_slice(&content);
        let sig: Signature = self.key.sign(&sign_content("FramedContentTBS", &tbs));
        let mut msg = vec![0, 1, 0, 1];
        msg.extend_from_slice(&content);
        put_vec(&mut msg, sig.to_der().as_bytes());
        let mut hashed = vec![];
        put_vec(&mut hashed, b"MLS 1.0 Proposal Reference");
        put_vec(&mut hashed, &msg[2..]);
        let r = Sha256::digest(&hashed).to_vec();
        (msg, r)
    }

    fn add(&self, group_id: &[u8], epoch: u64, key_package: &[u8]) -> (Vec<u8>, Vec<u8>) {
        let mut p = 1u16.to_be_bytes().to_vec();
        p.extend_from_slice(key_package);
        self.proposal(group_id, epoch, &p)
    }

    fn remove(&self, group_id: &[u8], epoch: u64, leaf: u32) -> (Vec<u8>, Vec<u8>) {
        let mut p = 3u16.to_be_bytes().to_vec();
        p.extend_from_slice(&leaf.to_be_bytes());
        self.proposal(group_id, epoch, &p)
    }
}

impl Default for ExternalSender {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Kind {
    Add(i64),
    Remove { leaf: u32, user: i64 },
}

struct Proposal {
    r: Vec<u8>,
    msg: Vec<u8>,
    kind: Kind,
    /// Who it was sent to; each of them must include it in their commit.
    to: HashSet<i64>,
}

struct Transition {
    id: u16,
    waiting: HashSet<i64>,
    everyone: Vec<i64>,
    downgrade: bool,
}

/// What the server knows about one room's MLS group.
pub struct Group {
    /// The protocol version the room uses now: VERSION, or 0 for transport encryption only.
    pub version: u16,
    group_id: Vec<u8>,
    /// 0 while no group exists yet.
    epoch: u64,
    leaves: Vec<Option<i64>>,
    key_packages: HashMap<i64, Vec<u8>>,
    proposals: Vec<Proposal>,
    transition: Option<Transition>,
    next_transition: u16,
}

impl Group {
    fn new(channel_id: i64, version: u16) -> Self {
        Self {
            version,
            group_id: (channel_id as u64).to_be_bytes().to_vec(),
            epoch: 0,
            leaves: vec![],
            key_packages: HashMap::new(),
            proposals: vec![],
            transition: None,
            next_transition: 1,
        }
    }

    /// Forget the group, keeping the room's version and transition counter.
    fn reset(&mut self) {
        self.epoch = 0;
        self.leaves.clear();
        self.key_packages.clear();
        self.proposals.clear();
    }

    fn established(&self) -> bool {
        self.epoch > 0
    }

    fn leaf_of(&self, user: i64) -> Option<u32> {
        self.leaves.iter().position(|l| *l == Some(user)).map(|i| i as u32)
    }

    fn members(&self) -> Vec<i64> {
        self.leaves.iter().flatten().copied().collect()
    }

    fn take_transition_id(&mut self) -> u16 {
        let id = self.next_transition;
        self.next_transition = self.next_transition.checked_add(1).unwrap_or(1);
        id
    }
}

/// Messages to send once the group's lock is released.
#[derive(Default)]
struct Outbox {
    json: Vec<(i64, u64, serde_json::Value)>,
    bin: Vec<(i64, Vec<u8>)>,
    /// A transition to execute after TRANSITION_TIMEOUT if clients are slow.
    timer: Option<u16>,
}

impl Outbox {
    fn proposals(&mut self, to: impl IntoIterator<Item = i64>, append: bool, items: &[&[u8]]) {
        let mut body = vec![];
        for it in items {
            if append {
                body.extend_from_slice(it);
            } else {
                put_vec(&mut body, it);
            }
        }
        let mut m = vec![op::PROPOSALS, if append { 0 } else { 1 }];
        put_vec(&mut m, &body);
        for u in to {
            self.bin.push((u, m.clone()));
        }
    }
}

type Peers = HashMap<i64, Arc<Peer>>;

impl VoiceServer {
    fn room_peers(&self, channel_id: i64) -> Peers {
        self.rooms.get(&channel_id).map(|r| r.clone()).unwrap_or_default()
    }

    fn group(&self, channel_id: i64, version: u16) -> Arc<Mutex<Group>> {
        self.groups.entry(channel_id).or_insert_with(|| Arc::new(Mutex::new(Group::new(channel_id, version)))).clone()
    }

    fn flush(self: &Arc<Self>, channel_id: i64, peers: &Peers, out: Outbox) {
        for (u, opcode, d) in out.json {
            if let Some(p) = peers.get(&u) {
                p.send(opcode, d);
            }
        }
        for (u, m) in out.bin {
            if let Some(p) = peers.get(&u) {
                p.send_bin(m);
            }
        }
        if let Some(id) = out.timer {
            let server = self.clone();
            tokio::spawn(async move {
                tokio::time::sleep(TRANSITION_TIMEOUT).await;
                let Some(g) = server.groups.get(&channel_id).map(|g| g.clone()) else { return };
                let mut out = Outbox::default();
                {
                    let mut g = g.lock().unwrap();
                    if g.transition.as_ref().is_some_and(|t| t.id == id) {
                        execute(&mut g, &mut out);
                    }
                }
                let peers = server.room_peers(channel_id);
                server.flush(channel_id, &peers, out);
            });
        }
    }

    /// The protocol version for a client finishing its handshake (op 4). Starts a
    /// downgrade if a client without DAVE joins a room that uses it.
    pub(super) fn dave_join(self: &Arc<Self>, p: &Arc<Peer>) -> u16 {
        let peers = self.room_peers(p.channel_id);
        let offer = self.state.cfg.voice.dave && p.dave;
        let alone = peers.values().all(|o| o.user_id == p.user_id);
        let g = self.group(p.channel_id, if offer { VERSION } else { 0 });
        let mut out = Outbox::default();
        let version = {
            let mut g = g.lock().unwrap();
            if alone && g.transition.is_none() {
                g.reset();
                g.version = if offer { VERSION } else { 0 };
            }
            if g.version != 0 && !offer {
                // Everyone else stops encrypting end to end once they're ready.
                let id = g.take_transition_id();
                let everyone: Vec<i64> = peers.values().filter(|o| o.dave && o.user_id != p.user_id).map(|o| o.user_id).collect();
                for u in &everyone {
                    out.json.push((*u, op::PREPARE_TRANSITION, json!({"protocol_version": 0, "transition_id": id})));
                }
                g.reset();
                g.version = 0;
                g.transition = Some(Transition { id, waiting: everyone.iter().copied().collect(), everyone, downgrade: true });
                out.timer = Some(id);
            }
            g.version
        };
        self.flush(p.channel_id, &peers, out);
        version
    }

    /// Sent right after op 4 when the room uses DAVE.
    pub(super) fn dave_external_sender(&self, p: &Peer) {
        let mut m = vec![op::EXTERNAL_SENDER];
        m.extend_from_slice(&self.dave_sender.package);
        p.send_bin(m);
    }

    /// A binary message from a client.
    pub(super) fn dave_binary(self: &Arc<Self>, p: &Arc<Peer>, msg: &[u8]) {
        let Some((&opcode, body)) = msg.split_first() else { return };
        let peers = self.room_peers(p.channel_id);
        let Some(g) = self.groups.get(&p.channel_id).map(|g| g.clone()) else { return };
        let mut out = Outbox::default();
        let result = {
            let mut g = g.lock().unwrap();
            if g.version == 0 {
                Ok(())
            } else {
                match opcode {
                    op::KEY_PACKAGE => self.key_package(&mut g, &peers, p.user_id, body, &mut out),
                    op::COMMIT_WELCOME => self.commit(&mut g, &peers, p.user_id, body, &mut out),
                    _ => Ok(()),
                }
            }
        };
        if let Err(e) = result {
            tracing::debug!(user = p.user_id, opcode, "DAVE message refused: {e}");
        }
        self.flush(p.channel_id, &peers, out);
    }

    /// Op 23 and op 31.
    pub(super) fn dave_json(self: &Arc<Self>, p: &Arc<Peer>, opcode: u64, d: &serde_json::Value) {
        let Some(g) = self.groups.get(&p.channel_id).map(|g| g.clone()) else { return };
        let peers = self.room_peers(p.channel_id);
        let tid = d.get("transition_id").and_then(|v| v.as_u64()).unwrap_or(0) as u16;
        let mut out = Outbox::default();
        {
            let mut g = g.lock().unwrap();
            if opcode == op::READY_FOR_TRANSITION {
                ready(&mut g, p.user_id, tid, &mut out);
            } else if opcode == op::INVALID_COMMIT_WELCOME && g.version != 0 {
                // Take the member out; its new key package will add it back.
                ready(&mut g, p.user_id, tid, &mut out);
                if let Some(leaf) = g.leaf_of(p.user_id) {
                    if !g.proposals.iter().any(|x| x.kind == Kind::Remove { leaf, user: p.user_id }) {
                        self.propose(&mut g, &peers, Kind::Remove { leaf, user: p.user_id }, &mut out);
                    }
                }
            }
        }
        self.flush(p.channel_id, &peers, out);
    }

    /// A client left the room (`p` is no longer in it).
    pub(super) fn dave_leave(self: &Arc<Self>, p: &Arc<Peer>) {
        let Some(g) = self.groups.get(&p.channel_id).map(|g| g.clone()) else { return };
        let peers: Peers = self.room_peers(p.channel_id).into_iter().filter(|(_, o)| !Arc::ptr_eq(o, p)).collect();
        if peers.is_empty() {
            self.groups.remove(&p.channel_id);
            return;
        }
        let user = p.user_id;
        let mut out = Outbox::default();
        {
            let mut g = g.lock().unwrap();
            let rejoining = peers.contains_key(&user);
            if !rejoining {
                g.key_packages.remove(&user);
            }
            // Withdraw its pending add, and stop expecting its commit.
            let mut revoked: Vec<Proposal> = vec![];
            let mut i = 0;
            while i < g.proposals.len() {
                if g.proposals[i].kind == Kind::Add(user) && !rejoining {
                    revoked.push(g.proposals.remove(i));
                } else {
                    g.proposals[i].to.remove(&user);
                    i += 1;
                }
            }
            for r in &revoked {
                out.proposals(r.to.iter().copied().filter(|u| *u != user), false, &[&r.r]);
            }
            if !rejoining {
                let current = g.transition.as_ref().map(|t| t.id).unwrap_or(0);
                ready(&mut g, user, current, &mut out);
            }
            let all_dave = peers.values().all(|o| o.dave);
            if g.version == 0 {
                if all_dave && self.state.cfg.voice.dave && g.transition.is_none() {
                    // The last client without DAVE left: start a group.
                    g.reset();
                    g.version = VERSION;
                    for o in peers.values() {
                        out.json.push((o.user_id, op::PREPARE_EPOCH, json!({"protocol_version": VERSION, "epoch": 1})));
                        let mut m = vec![op::EXTERNAL_SENDER];
                        m.extend_from_slice(&self.dave_sender.package);
                        out.bin.push((o.user_id, m));
                    }
                }
            } else if let Some(leaf) = g.leaf_of(user) {
                let others: Vec<i64> = g.members().into_iter().filter(|m| *m != user && peers.contains_key(m)).collect();
                if peers.len() == 1 || others.is_empty() {
                    // One client left, or only clients still waiting to join: start over,
                    // so no single member keeps control of the old group.
                    g.reset();
                    for o in peers.values() {
                        out.json.push((o.user_id, op::PREPARE_EPOCH, json!({"protocol_version": g.version, "epoch": 1})));
                        if peers.len() == 1 {
                            out.json.push((o.user_id, op::PREPARE_TRANSITION, json!({"protocol_version": g.version, "transition_id": 0})));
                        }
                    }
                } else {
                    self.propose(&mut g, &peers, Kind::Remove { leaf, user }, &mut out);
                }
            }
        }
        self.flush(p.channel_id, &peers, out);
    }

    fn propose(&self, g: &mut Group, peers: &Peers, kind: Kind, out: &mut Outbox) {
        let (msg, r) = match kind {
            Kind::Add(u) => {
                let Some(kp) = g.key_packages.get(&u) else { return };
                self.dave_sender.add(&g.group_id, g.epoch, kp)
            }
            Kind::Remove { leaf, .. } => self.dave_sender.remove(&g.group_id, g.epoch, leaf),
        };
        let subject = match kind {
            Kind::Add(u) | Kind::Remove { user: u, .. } => u,
        };
        // Members commit it; before a group exists, every other client with a
        // key package has a group of its own and may be the one to create it.
        let to: HashSet<i64> = if g.established() {
            g.members().into_iter().filter(|m| peers.contains_key(m) && *m != subject).collect()
        } else {
            g.key_packages.keys().copied().filter(|u| *u != subject && peers.contains_key(u)).collect()
        };
        out.proposals(to.iter().copied(), true, &[&msg]);
        g.proposals.push(Proposal { r, msg, kind, to });
    }

    fn key_package(&self, g: &mut Group, peers: &Peers, user: i64, body: &[u8], out: &mut Outbox) -> Res<()> {
        let kp = parse_key_package(body, user)?;
        // A newer key package replaces one still waiting.
        if let Some(i) = g.proposals.iter().position(|x| x.kind == Kind::Add(user)) {
            let old = g.proposals.remove(i);
            out.proposals(old.to.iter().copied(), false, &[&old.r]);
        }
        g.key_packages.insert(user, kp.body);
        if g.established() {
            if let Some(leaf) = g.leaf_of(user) {
                if !g.proposals.iter().any(|x| x.kind == Kind::Remove { leaf, user }) {
                    self.propose(g, peers, Kind::Remove { leaf, user }, out);
                }
            }
        } else {
            // Catch the newcomer up on everyone else waiting to be added.
            let msgs: Vec<Vec<u8>> = g.proposals.iter_mut().filter(|x| matches!(x.kind, Kind::Add(u) if u != user)).map(|x| {
                x.to.insert(user);
                x.msg.clone()
            }).collect();
            if !msgs.is_empty() {
                let refs: Vec<&[u8]> = msgs.iter().map(|m| m.as_slice()).collect();
                out.proposals([user], true, &refs);
            }
        }
        self.propose(g, peers, Kind::Add(user), out);
        Ok(())
    }

    fn commit(&self, g: &mut Group, peers: &Peers, user: i64, body: &[u8], out: &mut Outbox) -> Res<()> {
        let c = parse_commit(body)?;
        if c.group_id != g.group_id || c.epoch != g.epoch {
            tracing::debug!(commit_epoch = c.epoch, epoch = g.epoch, "stale commit");
            return Err("commit is for another group or epoch");
        }
        if c.inline || c.refs.is_empty() {
            return Err("commit must reference the server's proposals only");
        }
        if g.established() {
            if g.leaves.get(c.sender_leaf as usize).copied().flatten() != Some(user) {
                return Err("commit sender is not this member");
            }
        } else if c.sender_leaf != 0 || !g.key_packages.contains_key(&user) {
            return Err("group creator must be leaf 0 and have a key package");
        }
        let mut chosen = vec![];
        for r in &c.refs {
            let i = g.proposals.iter().position(|x| &x.r == r).ok_or("commit references an unknown proposal")?;
            chosen.push(i);
        }
        if g.proposals.iter().enumerate().any(|(i, x)| x.to.contains(&user) && !chosen.contains(&i)) {
            return Err("commit leaves out a proposal");
        }
        let welcome = &body[c.len..];
        let kinds: Vec<Kind> = chosen.iter().map(|i| g.proposals[*i].kind).collect();
        let added: Vec<i64> = kinds.iter().filter_map(|k| if let Kind::Add(u) = k { Some(*u) } else { None }).collect();
        if !added.is_empty() && welcome.is_empty() {
            return Err("commit adds members without a welcome");
        }
        // The tree after the commit: removes, then adds into the leftmost free leaf.
        let mut leaves = if g.established() { g.leaves.clone() } else { vec![Some(user)] };
        for k in &kinds {
            if let Kind::Remove { leaf, .. } = k {
                if let Some(l) = leaves.get_mut(*leaf as usize) {
                    *l = None;
                }
            }
        }
        for u in &added {
            match leaves.iter().position(|l| l.is_none()) {
                Some(i) => leaves[i] = Some(*u),
                None => leaves.push(Some(*u)),
            }
        }
        while leaves.last() == Some(&None) {
            leaves.pop();
        }
        // Accept it.
        let mut left: Vec<Proposal> = vec![];
        for (i, p) in std::mem::take(&mut g.proposals).into_iter().enumerate() {
            if !chosen.contains(&i) {
                left.push(p);
            }
        }
        for u in &added {
            g.key_packages.remove(u);
        }
        if !g.established() {
            // Clients that weren't added keep waiting with their key packages.
            g.key_packages.remove(&user);
        }
        g.leaves = leaves;
        g.epoch += 1;
        if let Some(t) = g.transition.as_ref().map(|t| t.id) {
            ready_all(g, t, out);
        }
        let id = g.take_transition_id();
        let members = g.members();
        let mut announce = vec![op::ANNOUNCE_COMMIT];
        announce.extend_from_slice(&id.to_be_bytes());
        announce.extend_from_slice(&body[..c.len]);
        let mut welcome_msg = vec![op::WELCOME];
        welcome_msg.extend_from_slice(&id.to_be_bytes());
        welcome_msg.extend_from_slice(welcome);
        for m in &members {
            out.bin.push((*m, if added.contains(m) { welcome_msg.clone() } else { announce.clone() }));
        }
        g.transition = Some(Transition { id, waiting: members.iter().copied().collect(), everyone: members, downgrade: false });
        out.timer = Some(id);
        // Proposals the commit didn't cover belong to the old epoch: propose them again.
        for p in left {
            match p.kind {
                Kind::Add(u) if peers.contains_key(&u) && g.key_packages.contains_key(&u) => self.propose(g, peers, p.kind, out),
                Kind::Remove { leaf, user } if g.leaves.get(leaf as usize).copied().flatten() == Some(user) => self.propose(g, peers, p.kind, out),
                _ => {}
            }
        }
        Ok(())
    }
}

/// A client is ready for transition `id`; run it once everyone is.
fn ready(g: &mut Group, user: i64, id: u16, out: &mut Outbox) {
    let Some(t) = g.transition.as_mut() else { return };
    if t.id != id {
        return;
    }
    t.waiting.remove(&user);
    if t.waiting.is_empty() {
        execute(g, out);
    }
}

fn ready_all(g: &mut Group, id: u16, out: &mut Outbox) {
    if g.transition.as_ref().is_some_and(|t| t.id == id) {
        execute(g, out);
    }
}

fn execute(g: &mut Group, out: &mut Outbox) {
    let Some(t) = g.transition.take() else { return };
    for u in &t.everyone {
        out.json.push((*u, op::EXECUTE_TRANSITION, json!({"transition_id": t.id})));
    }
    if t.downgrade {
        g.reset();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn varints_round_trip() {
        for n in [0usize, 1, 63, 64, 300, 16383, 16384, 70_000] {
            let mut v = vec![];
            put_varint(&mut v, n);
            assert_eq!(Reader::new(&v).varint().unwrap(), n);
        }
    }

    #[test]
    fn proposals_are_signed_by_the_external_sender() {
        let s = ExternalSender::new();
        let (msg, r) = s.remove(&7u64.to_be_bytes(), 3, 1);
        assert_eq!(r.len(), 32);
        // Parse it back: header, content, signature.
        let mut rd = Reader::new(&msg);
        assert_eq!((rd.u16().unwrap(), rd.u16().unwrap()), (1, 1));
        let start = rd.pos;
        assert_eq!(rd.vec().unwrap(), 7u64.to_be_bytes());
        assert_eq!(rd.u64().unwrap(), 3);
        assert_eq!((rd.u8().unwrap(), rd.u32().unwrap()), (2, 0));
        rd.vec().unwrap();
        assert_eq!((rd.u8().unwrap(), rd.u16().unwrap(), rd.u32().unwrap()), (2, 3, 1));
        let end = rd.pos;
        let sig = rd.vec().unwrap();
        assert!(rd.done());
        let mut tbs = vec![0, 1, 0, 1];
        tbs.extend_from_slice(&msg[start..end]);
        let mut pk = Reader::new(&s.package);
        assert!(verify(pk.vec().unwrap(), "FramedContentTBS", &tbs, sig));
    }
}
