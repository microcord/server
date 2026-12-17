//! Just enough of MLS (RFC 9420) for a blind delivery service: reading key
//! packages, commits, application message headers and GroupInfo, and signing
//! the server's own external Remove proposals. Nothing here can decrypt.
//!
//! Every ciphersuite the server accepts signs with Ed25519 and hashes with
//! SHA-256, so those are the only primitives used.

use ed25519_dalek::{Signer, SigningKey, Verifier, VerifyingKey};
use sha2::{Digest, Sha256};

pub type Res<T> = Result<T, &'static str>;

// ---- TLS presentation language (RFC 9420 section 2.1) ----

pub fn put_varint(out: &mut Vec<u8>, n: usize) {
    if n < 1 << 6 {
        out.push(n as u8);
    } else if n < 1 << 14 {
        out.extend_from_slice(&(0x4000 | n as u16).to_be_bytes());
    } else {
        out.extend_from_slice(&(0x8000_0000 | n as u32).to_be_bytes());
    }
}

pub fn put_vec(out: &mut Vec<u8>, b: &[u8]) {
    put_varint(out, b.len());
    out.extend_from_slice(b);
}

pub struct Reader<'a> {
    b: &'a [u8],
    pub pos: usize,
}

impl<'a> Reader<'a> {
    pub fn new(b: &'a [u8]) -> Self {
        Self { b, pos: 0 }
    }
    pub fn take(&mut self, n: usize) -> Res<&'a [u8]> {
        let end = self.pos.checked_add(n).filter(|e| *e <= self.b.len()).ok_or("truncated MLS message")?;
        let s = &self.b[self.pos..end];
        self.pos = end;
        Ok(s)
    }
    pub fn u8(&mut self) -> Res<u8> {
        Ok(self.take(1)?[0])
    }
    pub fn u16(&mut self) -> Res<u16> {
        Ok(u16::from_be_bytes(self.take(2)?.try_into().unwrap()))
    }
    pub fn u32(&mut self) -> Res<u32> {
        Ok(u32::from_be_bytes(self.take(4)?.try_into().unwrap()))
    }
    pub fn u64(&mut self) -> Res<u64> {
        Ok(u64::from_be_bytes(self.take(8)?.try_into().unwrap()))
    }
    pub fn varint(&mut self) -> Res<usize> {
        let first = self.u8()?;
        Ok(match first >> 6 {
            0 => (first & 0x3f) as usize,
            1 => {
                let n = ((first as usize & 0x3f) << 8) | self.u8()? as usize;
                if n < 1 << 6 {
                    return Err("non-minimal length");
                }
                n
            }
            2 => {
                let rest = self.take(3)?;
                let n = ((first as usize & 0x3f) << 24) | (rest[0] as usize) << 16 | (rest[1] as usize) << 8 | rest[2] as usize;
                if n < 1 << 14 {
                    return Err("non-minimal length");
                }
                n
            }
            _ => return Err("bad length"),
        })
    }
    pub fn vec(&mut self) -> Res<&'a [u8]> {
        let n = self.varint()?;
        self.take(n)
    }
    pub fn done(&self) -> bool {
        self.pos == self.b.len()
    }
    pub fn rest(&self) -> &'a [u8] {
        &self.b[self.pos..]
    }
}

/// `SignWithLabel` input: the label and the content, each as a vector.
pub fn sign_content(label: &str, content: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(content.len() + 40);
    put_vec(&mut v, format!("MLS 1.0 {label}").as_bytes());
    put_vec(&mut v, content);
    v
}

pub fn verify_ed25519(public: &[u8], label: &str, content: &[u8], sig: &[u8]) -> bool {
    let (Ok(pk), Ok(sig)) = (<[u8; 32]>::try_from(public), <[u8; 64]>::try_from(sig)) else { return false };
    let Ok(key) = VerifyingKey::from_bytes(&pk) else { return false };
    key.verify(&sign_content(label, content), &ed25519_dalek::Signature::from_bytes(&sig)).is_ok()
}

/// `RefHash(label, value)` with SHA-256.
pub fn ref_hash(label: &str, value: &[u8]) -> Vec<u8> {
    let mut v = vec![];
    put_vec(&mut v, label.as_bytes());
    put_vec(&mut v, value);
    Sha256::digest(&v).to_vec()
}

// ---- Wire formats ----

pub const WIRE_PUBLIC: u16 = 1;
pub const WIRE_PRIVATE: u16 = 2;
pub const WIRE_WELCOME: u16 = 3;
pub const WIRE_GROUP_INFO: u16 = 4;
pub const WIRE_KEY_PACKAGE: u16 = 5;

/// Reads the MLSMessage header (version 1, then the wire format).
fn header(r: &mut Reader) -> Res<u16> {
    if r.u16()? != 1 {
        return Err("not an MLS 1.0 message");
    }
    r.u16()
}

/// The wire format of an MLSMessage.
pub fn wire_format(msg: &[u8]) -> Res<u16> {
    header(&mut Reader::new(msg))
}

/// The basic credential of a leaf: the 16-byte identity `user_id || device_id`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeviceIdentity {
    pub user_id: i64,
    pub device_id: i64,
}

impl DeviceIdentity {
    pub fn parse(identity: &[u8]) -> Res<Self> {
        if identity.len() != 16 {
            return Err("credential identity must be 16 bytes: user id and device id");
        }
        let u = u64::from_be_bytes(identity[..8].try_into().unwrap());
        let d = u64::from_be_bytes(identity[8..].try_into().unwrap());
        if u > i64::MAX as u64 || d > i64::MAX as u64 {
            return Err("bad id in credential identity");
        }
        Ok(Self { user_id: u as i64, device_id: d as i64 })
    }
    pub fn bytes(&self) -> [u8; 16] {
        let mut b = [0u8; 16];
        b[..8].copy_from_slice(&(self.user_id as u64).to_be_bytes());
        b[8..].copy_from_slice(&(self.device_id as u64).to_be_bytes());
        b
    }
}

/// What the server learns from a LeafNode.
pub struct Leaf {
    pub signature_key: Vec<u8>,
    pub identity: DeviceIdentity,
    /// 1 key_package, 2 update, 3 commit.
    pub source: u8,
    pub lifetime: Option<(u64, u64)>,
    /// Bytes of LeafNodeTBS's own part (everything before the signature).
    pub tbs: Vec<u8>,
    pub signature: Vec<u8>,
}

fn credential(r: &mut Reader) -> Res<DeviceIdentity> {
    match r.u16()? {
        1 => DeviceIdentity::parse(r.vec()?),
        _ => Err("only basic credentials are allowed"),
    }
}

fn leaf_node(r: &mut Reader) -> Res<Leaf> {
    let start = r.pos;
    r.vec()?; // encryption key
    let signature_key = r.vec()?.to_vec();
    let identity = credential(r)?;
    for _ in 0..5 {
        r.vec()?; // capabilities: versions, ciphersuites, extensions, proposals, credentials
    }
    let source = r.u8()?;
    let mut lifetime = None;
    match source {
        1 => lifetime = Some((r.u64()?, r.u64()?)),
        2 => {}
        3 => {
            r.vec()?; // parent hash
        }
        _ => return Err("bad leaf node source"),
    }
    r.vec()?; // extensions
    let tbs = r.b[start..r.pos].to_vec();
    let signature = r.vec()?.to_vec();
    Ok(Leaf { signature_key, identity, source, lifetime, tbs, signature })
}

/// A KeyPackage, checked: well formed and correctly signed.
pub struct KeyPackage {
    pub ciphersuite: u16,
    pub leaf: Leaf,
    /// As an MLSMessage (wire format 5), the form stored and handed out.
    pub message: Vec<u8>,
    /// The bare KeyPackage, as an Add proposal carries it.
    pub body: Vec<u8>,
}

fn key_package_body(r: &mut Reader) -> Res<(u16, Leaf, usize, Vec<u8>)> {
    let start = r.pos;
    if r.u16()? != 1 {
        return Err("key package must be MLS 1.0");
    }
    let ciphersuite = r.u16()?;
    r.vec()?; // init key
    let leaf = leaf_node(r)?;
    r.vec()?; // extensions
    let tbs_end = r.pos;
    let sig = r.vec()?.to_vec();
    let _ = start;
    Ok((ciphersuite, leaf, tbs_end, sig))
}

/// Parses and checks a key package sent either as an MLSMessage or bare.
pub fn parse_key_package(msg: &[u8]) -> Res<KeyPackage> {
    let mut r = Reader::new(msg);
    if msg.get(..4) == Some(&[0, 1, 0, 5]) {
        r.take(4)?;
    }
    let start = r.pos;
    let (ciphersuite, leaf, tbs_end, sig) = key_package_body(&mut r)?;
    if !r.done() {
        return Err("trailing bytes after key package");
    }
    if leaf.source != 1 {
        return Err("key package leaf must come from a key package");
    }
    if !verify_ed25519(&leaf.signature_key, "LeafNodeTBS", &leaf.tbs, &leaf.signature) {
        return Err("key package leaf node signature is invalid");
    }
    if !verify_ed25519(&leaf.signature_key, "KeyPackageTBS", &msg[start..tbs_end], &sig) {
        return Err("key package signature is invalid");
    }
    let body = msg[start..].to_vec();
    let mut message = vec![0, 1, 0, 5];
    message.extend_from_slice(&body);
    Ok(KeyPackage { ciphersuite, leaf, message, body })
}

/// `KeyPackageRef` of a bare KeyPackage.
pub fn key_package_ref(body: &[u8]) -> Vec<u8> {
    ref_hash("MLS 1.0 KeyPackage Reference", body)
}

/// The cleartext header of a PrivateMessage.
pub struct PrivateHeader {
    pub group_id: Vec<u8>,
    pub epoch: u64,
    pub content_type: u8,
}

pub fn parse_private(msg: &[u8]) -> Res<PrivateHeader> {
    let mut r = Reader::new(msg);
    if header(&mut r)? != WIRE_PRIVATE {
        return Err("not an MLS private message");
    }
    let group_id = r.vec()?.to_vec();
    let epoch = r.u64()?;
    let content_type = r.u8()?;
    r.vec()?; // authenticated data
    r.vec()?; // encrypted sender data
    r.vec()?; // ciphertext
    if !r.done() {
        return Err("trailing bytes after private message");
    }
    Ok(PrivateHeader { group_id, epoch, content_type })
}

#[derive(Debug, Clone, PartialEq)]
pub enum Sender {
    Member(u32),
    NewMemberCommit,
}

#[derive(Debug)]
pub enum Proposal {
    Ref(Vec<u8>),
    Add { identity: DeviceIdentity, signature_key: Vec<u8>, ciphersuite: u16 },
    Update,
    Remove(u32),
    PreSharedKey,
    ReInit,
    ExternalInit,
    GroupContextExtensions,
}

pub struct Commit {
    pub group_id: Vec<u8>,
    pub epoch: u64,
    pub sender: Sender,
    pub proposals: Vec<Proposal>,
    /// The committer's new leaf, when the commit has an update path.
    pub path_leaf: Option<Leaf>,
}

fn extensions(r: &mut Reader) -> Res<Vec<(u16, Vec<u8>)>> {
    let mut er = Reader::new(r.vec()?);
    let mut out = vec![];
    while !er.done() {
        let t = er.u16()?;
        out.push((t, er.vec()?.to_vec()));
    }
    Ok(out)
}

fn proposal(r: &mut Reader) -> Res<Proposal> {
    Ok(match r.u16()? {
        1 => {
            let (ciphersuite, leaf, _, _) = key_package_body(r)?;
            Proposal::Add { identity: leaf.identity, signature_key: leaf.signature_key, ciphersuite }
        }
        2 => {
            leaf_node(r)?;
            Proposal::Update
        }
        3 => Proposal::Remove(r.u32()?),
        4 => {
            match r.u8()? {
                1 => {
                    r.vec()?;
                }
                2 => {
                    r.u8()?;
                    r.vec()?;
                    r.u64()?;
                }
                _ => return Err("bad pre-shared key type"),
            }
            r.vec()?; // nonce
            Proposal::PreSharedKey
        }
        5 => {
            r.vec()?;
            r.u16()?;
            r.u16()?;
            r.vec()?;
            Proposal::ReInit
        }
        6 => {
            r.vec()?;
            Proposal::ExternalInit
        }
        7 => {
            r.vec()?;
            Proposal::GroupContextExtensions
        }
        _ => return Err("unknown proposal type"),
    })
}

/// Parses a commit, which must be an MLS public message (handshake messages go
/// in the clear so the server can check who is added and removed).
pub fn parse_commit(msg: &[u8]) -> Res<Commit> {
    let mut r = Reader::new(msg);
    if header(&mut r)? != WIRE_PUBLIC {
        return Err("commits must be MLS public messages");
    }
    let group_id = r.vec()?.to_vec();
    let epoch = r.u64()?;
    let sender = match r.u8()? {
        1 => Sender::Member(r.u32()?),
        4 => Sender::NewMemberCommit,
        _ => return Err("commits must come from a member or a joiner"),
    };
    r.vec()?; // authenticated data
    if r.u8()? != 3 {
        return Err("not a commit");
    }
    let mut proposals = vec![];
    let mut pr = Reader::new(r.vec()?);
    while !pr.done() {
        match pr.u8()? {
            1 => proposals.push(proposal(&mut pr)?),
            2 => proposals.push(Proposal::Ref(pr.vec()?.to_vec())),
            _ => return Err("bad proposal-or-ref"),
        }
    }
    let path_leaf = match r.u8()? {
        0 => None,
        1 => {
            let l = leaf_node(&mut r)?;
            r.vec()?; // path nodes
            Some(l)
        }
        _ => return Err("bad optional"),
    };
    r.vec()?; // signature
    r.vec()?; // confirmation tag
    if matches!(sender, Sender::Member(_)) {
        r.vec()?; // membership tag
    }
    if !r.done() {
        return Err("trailing bytes after commit");
    }
    Ok(Commit { group_id, epoch, sender, proposals, path_leaf })
}

/// The parts of a GroupInfo the server checks.
pub struct GroupInfo {
    pub ciphersuite: u16,
    pub group_id: Vec<u8>,
    pub epoch: u64,
    /// The signature keys in the group's external_senders extension, in order.
    pub external_senders: Vec<Vec<u8>>,
}

pub fn parse_group_info(msg: &[u8]) -> Res<GroupInfo> {
    let mut r = Reader::new(msg);
    if header(&mut r)? != WIRE_GROUP_INFO {
        return Err("not an MLS group info");
    }
    if r.u16()? != 1 {
        return Err("group info must be MLS 1.0");
    }
    let ciphersuite = r.u16()?;
    let group_id = r.vec()?.to_vec();
    let epoch = r.u64()?;
    r.vec()?; // tree hash
    r.vec()?; // confirmed transcript hash
    let mut external_senders = vec![];
    for (t, data) in extensions(&mut r)? {
        if t == 5 {
            let mut er = Reader::new(&data);
            let mut list = Reader::new(er.vec()?);
            while !list.done() {
                external_senders.push(list.vec()?.to_vec());
                credential_any(&mut list)?;
            }
        }
    }
    extensions(&mut r)?; // group info extensions
    r.vec()?; // confirmation tag
    r.u32()?; // signer
    r.vec()?; // signature
    if !r.done() {
        return Err("trailing bytes after group info");
    }
    Ok(GroupInfo { ciphersuite, group_id, epoch, external_senders })
}

/// Skips any credential (the server's own is basic, others may differ).
fn credential_any(r: &mut Reader) -> Res<()> {
    match r.u16()? {
        1 | 2 => {
            r.vec()?;
        }
        _ => return Err("unknown credential type"),
    }
    Ok(())
}

/// The group id of an encrypted channel: the channel id, 8 bytes big-endian.
pub fn group_id(channel_id: i64) -> [u8; 8] {
    (channel_id as u64).to_be_bytes()
}

/// The identity in the server's basic credential.
pub const SERVER_IDENTITY: &[u8] = b"microcord-e2ee-server";

/// The server's MLS external sender, used only to propose removals.
pub struct ExternalSender {
    key: SigningKey,
}

impl ExternalSender {
    pub fn from_seed(seed: [u8; 32]) -> Self {
        Self { key: SigningKey::from_bytes(&seed) }
    }

    pub fn public_key(&self) -> [u8; 32] {
        self.key.verifying_key().to_bytes()
    }

    /// The ExternalSender structure clients put first in external_senders.
    pub fn package(&self) -> Vec<u8> {
        let mut p = vec![];
        put_vec(&mut p, &self.public_key());
        p.extend_from_slice(&1u16.to_be_bytes());
        put_vec(&mut p, SERVER_IDENTITY);
        p
    }

    /// An external Remove proposal (an MLSMessage) and its proposal reference.
    pub fn remove(&self, group_id: &[u8], epoch: u64, leaf: u32) -> (Vec<u8>, Vec<u8>) {
        let mut content = vec![];
        put_vec(&mut content, group_id);
        content.extend_from_slice(&epoch.to_be_bytes());
        content.push(2); // sender: external
        content.extend_from_slice(&0u32.to_be_bytes()); // index in external_senders
        put_vec(&mut content, &[]); // authenticated data
        content.push(2); // content type: proposal
        content.extend_from_slice(&3u16.to_be_bytes()); // remove
        content.extend_from_slice(&leaf.to_be_bytes());
        let mut tbs = vec![0, 1, 0, 1]; // mls10, public message
        tbs.extend_from_slice(&content);
        let sig = self.key.sign(&sign_content("FramedContentTBS", &tbs));
        let mut msg = vec![0, 1, 0, 1];
        msg.extend_from_slice(&content);
        put_vec(&mut msg, &sig.to_bytes());
        // AuthenticatedContent: wire format, content, auth data (no membership tag).
        let r = ref_hash("MLS 1.0 Proposal Reference", &msg[2..]);
        (msg, r)
    }
}

/// Where the server puts a joining leaf: the leftmost blank one, else a new one.
pub fn place(leaves: &mut Vec<i64>, device: i64) -> u32 {
    if let Some(i) = leaves.iter().position(|d| *d == 0) {
        leaves[i] = device;
        i as u32
    } else {
        leaves.push(device);
        (leaves.len() - 1) as u32
    }
}

/// Drops blank leaves from the right end, as the tree is truncated.
pub fn truncate(leaves: &mut Vec<i64>) {
    while leaves.last() == Some(&0) {
        leaves.pop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn varints_round_trip() {
        for n in [0usize, 1, 63, 64, 16383, 16384, 1 << 20] {
            let mut v = vec![];
            put_vec(&mut v, &vec![7u8; n]);
            let mut r = Reader::new(&v);
            assert_eq!(r.vec().unwrap().len(), n);
            assert!(r.done());
        }
    }

    #[test]
    fn non_minimal_lengths_are_refused() {
        assert!(Reader::new(&[0x40, 0x01, 0]).vec().is_err());
    }

    #[test]
    fn identities_round_trip() {
        let id = DeviceIdentity { user_id: 1234567890123, device_id: 42 };
        assert_eq!(DeviceIdentity::parse(&id.bytes()).unwrap(), id);
        assert!(DeviceIdentity::parse(&[0; 15]).is_err());
    }

    #[test]
    fn leaves_fill_leftmost_blank() {
        let mut l = vec![5, 0, 7];
        assert_eq!(place(&mut l, 9), 1);
        assert_eq!(place(&mut l, 10), 3);
        l[3] = 0;
        l[2] = 0;
        truncate(&mut l);
        assert_eq!(l, vec![5, 9]);
    }

    #[test]
    fn server_removes_are_signed() {
        let s = ExternalSender::from_seed([3; 32]);
        let (msg, r) = s.remove(&group_id(99), 4, 2);
        assert_eq!(wire_format(&msg).unwrap(), WIRE_PUBLIC);
        assert_eq!(r.len(), 32);
        // The signature covers everything before it.
        // A 64-byte vector has a 2-byte varint length (0x40 0x40).
        let sig_at = msg.len() - 64;
        assert_eq!(&msg[sig_at - 2..sig_at], &[0x40, 0x40]);
        let tbs = &msg[..sig_at - 2];
        assert!(verify_ed25519(&s.public_key(), "FramedContentTBS", tbs, &msg[sig_at..]));
    }
}
