//! SRTP and SRTCP (RFC 3711, RFC 7714) for WebRTC clients, keyed from DTLS-SRTP.
//!
//! Supported profiles: AEAD_AES_256_GCM, AEAD_AES_128_GCM and
//! AES128_CM_HMAC_SHA1_80. One `Context` protects one direction.

use std::collections::HashMap;

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes128Gcm, Aes256Gcm};
use ctr::cipher::{KeyIvInit, StreamCipher};
use hmac::{Hmac, Mac};
use sha1::Sha1;

type Aes128Ctr = ctr::Ctr128BE<aes::Aes128>;
type Aes256Ctr = ctr::Ctr128BE<aes::Aes256>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Profile {
    AesCm128Sha1_80,
    AeadAes128Gcm,
    AeadAes256Gcm,
}

impl Profile {
    fn key_len(self) -> usize {
        match self {
            Profile::AeadAes256Gcm => 32,
            _ => 16,
        }
    }
    fn salt_len(self) -> usize {
        match self {
            Profile::AesCm128Sha1_80 => 14,
            _ => 12,
        }
    }
    /// Bytes of DTLS keying material: two keys then two salts.
    pub fn material_len(self) -> usize {
        2 * (self.key_len() + self.salt_len())
    }
}

/// Splits DTLS-SRTP keying material into (client, server) master key and salt.
pub fn split_material(profile: Profile, km: &[u8]) -> Option<((Vec<u8>, Vec<u8>), (Vec<u8>, Vec<u8>))> {
    let (k, s) = (profile.key_len(), profile.salt_len());
    if km.len() < 2 * (k + s) {
        return None;
    }
    let ck = km[..k].to_vec();
    let sk = km[k..2 * k].to_vec();
    let cs = km[2 * k..2 * k + s].to_vec();
    let ss = km[2 * k + s..2 * k + 2 * s].to_vec();
    Some(((ck, cs), (sk, ss)))
}

/// The AES-CM key derivation of RFC 3711 section 4.3 (also used by RFC 7714).
fn derive(master_key: &[u8], master_salt: &[u8], label: u8, len: usize) -> Vec<u8> {
    let mut iv = [0u8; 16];
    iv[..master_salt.len().min(14)].copy_from_slice(&master_salt[..master_salt.len().min(14)]);
    iv[7] ^= label;
    let mut out = vec![0u8; len];
    if master_key.len() == 32 {
        Aes256Ctr::new(master_key.into(), &iv.into()).apply_keystream(&mut out);
    } else {
        Aes128Ctr::new(master_key.into(), &iv.into()).apply_keystream(&mut out);
    }
    out
}

struct Keys {
    enc: Vec<u8>,
    auth: Vec<u8>,
    salt: Vec<u8>,
}

impl Keys {
    fn new(p: Profile, key: &[u8], salt: &[u8], base: u8) -> Keys {
        Keys {
            enc: derive(key, salt, base, p.key_len()),
            auth: if p == Profile::AesCm128Sha1_80 { derive(key, salt, base + 1, 20) } else { vec![] },
            salt: derive(key, salt, base + 2, p.salt_len()),
        }
    }
}

/// Rollover counter tracking for one SSRC.
#[derive(Clone, Copy)]
struct Roc {
    roc: u32,
    last: u16,
}

impl Roc {
    /// RFC 3711 appendix A: the ROC that puts `seq` closest to the last one seen.
    fn guess(&self, seq: u16) -> u32 {
        let (s_l, roc) = (self.last as i32, self.roc);
        let seq = seq as i32;
        if s_l < 32768 {
            if seq - s_l > 32768 {
                roc.wrapping_sub(1)
            } else {
                roc
            }
        } else if s_l - 32768 > seq {
            roc.wrapping_add(1)
        } else {
            roc
        }
    }
    fn update(&mut self, roc: u32, seq: u16) {
        if roc > self.roc || (roc == self.roc && seq > self.last) {
            self.roc = roc;
            self.last = seq;
        }
    }
}

pub struct Context {
    profile: Profile,
    rtp: Keys,
    rtcp: Keys,
    rocs: HashMap<u32, Roc>,
    rtcp_index: u32,
}

const TAG_SHA1: usize = 10;
const TAG_GCM: usize = 16;

fn hmac_sha1(key: &[u8], parts: &[&[u8]]) -> [u8; 20] {
    let mut m = <Hmac<Sha1> as Mac>::new_from_slice(key).expect("any key length");
    for p in parts {
        m.update(p);
    }
    m.finalize().into_bytes().into()
}

fn cm_iv(salt: &[u8], ssrc: u32, index: u64) -> [u8; 16] {
    let mut iv = [0u8; 16];
    iv[..14].copy_from_slice(&salt[..14]);
    for (i, b) in ssrc.to_be_bytes().iter().enumerate() {
        iv[4 + i] ^= b;
    }
    for (i, b) in index.to_be_bytes()[2..].iter().enumerate() {
        iv[8 + i] ^= b;
    }
    iv
}

fn gcm_iv(salt: &[u8], ssrc: u32, hi: u32, lo: u16) -> [u8; 12] {
    let mut iv = [0u8; 12];
    iv[2..6].copy_from_slice(&ssrc.to_be_bytes());
    iv[6..10].copy_from_slice(&hi.to_be_bytes());
    iv[10..12].copy_from_slice(&lo.to_be_bytes());
    for (a, b) in iv.iter_mut().zip(salt) {
        *a ^= b;
    }
    iv
}

fn gcm_seal(key: &[u8], iv: &[u8; 12], aad: &[u8], msg: &[u8]) -> Option<Vec<u8>> {
    let p = Payload { msg, aad };
    if key.len() == 32 {
        Aes256Gcm::new(key.into()).encrypt(iv.into(), p).ok()
    } else {
        Aes128Gcm::new(key.into()).encrypt(iv.into(), p).ok()
    }
}

fn gcm_open(key: &[u8], iv: &[u8; 12], aad: &[u8], msg: &[u8]) -> Option<Vec<u8>> {
    let p = Payload { msg, aad };
    if key.len() == 32 {
        Aes256Gcm::new(key.into()).decrypt(iv.into(), p).ok()
    } else {
        Aes128Gcm::new(key.into()).decrypt(iv.into(), p).ok()
    }
}

fn ctr(key: &[u8], iv: &[u8; 16], data: &mut [u8]) {
    if key.len() == 32 {
        Aes256Ctr::new(key.into(), iv.into()).apply_keystream(data);
    } else {
        Aes128Ctr::new(key.into(), iv.into()).apply_keystream(data);
    }
}

impl Context {
    pub fn new(profile: Profile, master_key: &[u8], master_salt: &[u8]) -> Context {
        Context { profile, rtp: Keys::new(profile, master_key, master_salt, 0), rtcp: Keys::new(profile, master_key, master_salt, 3), rocs: HashMap::new(), rtcp_index: 0 }
    }

    /// Encrypts an RTP packet given in the clear.
    pub fn protect_rtp(&mut self, pkt: &[u8]) -> Option<Vec<u8>> {
        let h = super::crypto::rtp_header_len(pkt)?;
        let h = h + ext_body_len(pkt, h)?;
        let seq = u16::from_be_bytes([pkt[2], pkt[3]]);
        let ssrc = u32::from_be_bytes(pkt[8..12].try_into().ok()?);
        let st = self.rocs.entry(ssrc).or_insert(Roc { roc: 0, last: seq });
        let roc = st.guess(seq);
        st.update(roc, seq);
        let (head, body) = pkt.split_at(h);
        match self.profile {
            Profile::AesCm128Sha1_80 => {
                let mut out = pkt.to_vec();
                let iv = cm_iv(&self.rtp.salt, ssrc, ((roc as u64) << 16) | seq as u64);
                ctr(&self.rtp.enc, &iv, &mut out[h..]);
                let tag = hmac_sha1(&self.rtp.auth, &[&out, &roc.to_be_bytes()]);
                out.extend_from_slice(&tag[..TAG_SHA1]);
                Some(out)
            }
            _ => {
                let iv = gcm_iv(&self.rtp.salt, ssrc, roc, seq);
                let ct = gcm_seal(&self.rtp.enc, &iv, head, body)?;
                let mut out = head.to_vec();
                out.extend_from_slice(&ct);
                Some(out)
            }
        }
    }

    /// Decrypts and authenticates an SRTP packet; returns the RTP packet in the clear.
    pub fn unprotect_rtp(&mut self, pkt: &[u8]) -> Option<Vec<u8>> {
        let h = super::crypto::rtp_header_len(pkt)?;
        let h = h + ext_body_len(pkt, h)?;
        let tag = if self.profile == Profile::AesCm128Sha1_80 { TAG_SHA1 } else { TAG_GCM };
        if pkt.len() < h + tag {
            return None;
        }
        let seq = u16::from_be_bytes([pkt[2], pkt[3]]);
        let ssrc = u32::from_be_bytes(pkt[8..12].try_into().ok()?);
        // Nothing is stored until the packet proves genuine: forged packets must not
        // grow the map or move a real stream's rollover counter.
        let st = self.rocs.get(&ssrc).copied().unwrap_or(Roc { roc: 0, last: seq });
        let roc = st.guess(seq);
        let out = match self.profile {
            Profile::AesCm128Sha1_80 => {
                let (signed, got) = pkt.split_at(pkt.len() - TAG_SHA1);
                let want = hmac_sha1(&self.rtp.auth, &[signed, &roc.to_be_bytes()]);
                if !crate::auth::ct_eq(&want[..TAG_SHA1], got) {
                    return None;
                }
                let mut out = signed.to_vec();
                let iv = cm_iv(&self.rtp.salt, ssrc, ((roc as u64) << 16) | seq as u64);
                ctr(&self.rtp.enc, &iv, &mut out[h..]);
                out
            }
            _ => {
                let iv = gcm_iv(&self.rtp.salt, ssrc, roc, seq);
                let plain = gcm_open(&self.rtp.enc, &iv, &pkt[..h], &pkt[h..])?;
                let mut out = pkt[..h].to_vec();
                out.extend_from_slice(&plain);
                out
            }
        };
        self.rocs.entry(ssrc).or_insert(st).update(roc, seq);
        Some(out)
    }

    /// Encrypts an RTCP (compound) packet given in the clear.
    pub fn protect_rtcp(&mut self, pkt: &[u8]) -> Option<Vec<u8>> {
        if pkt.len() < 8 {
            return None;
        }
        let ssrc = u32::from_be_bytes(pkt[4..8].try_into().ok()?);
        self.rtcp_index = (self.rtcp_index + 1) & 0x7fff_ffff;
        let e_index = 0x8000_0000 | self.rtcp_index;
        match self.profile {
            Profile::AesCm128Sha1_80 => {
                let mut out = pkt.to_vec();
                let iv = cm_iv(&self.rtcp.salt, ssrc, self.rtcp_index as u64);
                ctr(&self.rtcp.enc, &iv, &mut out[8..]);
                out.extend_from_slice(&e_index.to_be_bytes());
                let tag = hmac_sha1(&self.rtcp.auth, &[&out]);
                out.extend_from_slice(&tag[..TAG_SHA1]);
                Some(out)
            }
            _ => {
                let iv = gcm_iv(&self.rtcp.salt, ssrc, 0, 0);
                let mut iv = iv;
                for (i, b) in self.rtcp_index.to_be_bytes().iter().enumerate() {
                    iv[8 + i] ^= b;
                }
                let mut aad = pkt[..8].to_vec();
                aad.extend_from_slice(&e_index.to_be_bytes());
                let ct = gcm_seal(&self.rtcp.enc, &iv, &aad, &pkt[8..])?;
                let mut out = pkt[..8].to_vec();
                out.extend_from_slice(&ct);
                out.extend_from_slice(&e_index.to_be_bytes());
                Some(out)
            }
        }
    }

    /// Decrypts and authenticates an SRTCP packet; returns RTCP in the clear.
    pub fn unprotect_rtcp(&mut self, pkt: &[u8]) -> Option<Vec<u8>> {
        let tag = if self.profile == Profile::AesCm128Sha1_80 { TAG_SHA1 } else { 0 };
        if pkt.len() < 8 + 4 + tag {
            return None;
        }
        let ssrc = u32::from_be_bytes(pkt[4..8].try_into().ok()?);
        match self.profile {
            Profile::AesCm128Sha1_80 => {
                let (signed, got) = pkt.split_at(pkt.len() - TAG_SHA1);
                let want = hmac_sha1(&self.rtcp.auth, &[signed]);
                if !crate::auth::ct_eq(&want[..TAG_SHA1], got) {
                    return None;
                }
                let e_index = u32::from_be_bytes(signed[signed.len() - 4..].try_into().ok()?);
                let mut out = signed[..signed.len() - 4].to_vec();
                if e_index & 0x8000_0000 != 0 {
                    let iv = cm_iv(&self.rtcp.salt, ssrc, (e_index & 0x7fff_ffff) as u64);
                    ctr(&self.rtcp.enc, &iv, &mut out[8..]);
                }
                Some(out)
            }
            _ => {
                let e_index = u32::from_be_bytes(pkt[pkt.len() - 4..].try_into().ok()?);
                let mut iv = gcm_iv(&self.rtcp.salt, ssrc, 0, 0);
                for (i, b) in (e_index & 0x7fff_ffff).to_be_bytes().iter().enumerate() {
                    iv[8 + i] ^= b;
                }
                let body = &pkt[8..pkt.len() - 4];
                let mut aad = pkt[..8].to_vec();
                aad.extend_from_slice(&e_index.to_be_bytes());
                let plain = if e_index & 0x8000_0000 != 0 {
                    gcm_open(&self.rtcp.enc, &iv, &aad, body)?
                } else {
                    // Unencrypted SRTCP: the body is authenticated only.
                    let (clear, t) = body.split_at(body.len().checked_sub(TAG_GCM)?);
                    let mut a = aad.clone();
                    a.splice(8..8, clear.iter().copied());
                    gcm_open(&self.rtcp.enc, &iv, &a, t)?;
                    clear.to_vec()
                };
                let mut out = pkt[..8].to_vec();
                out.extend_from_slice(&plain);
                Some(out)
            }
        }
    }
}

/// Length of the RTP header extension body that follows the 4-byte extension header.
fn ext_body_len(pkt: &[u8], h: usize) -> Option<usize> {
    if pkt[0] & 0x10 == 0 {
        return Some(0);
    }
    let words = u16::from_be_bytes([pkt[h - 2], pkt[h - 1]]) as usize;
    (pkt.len() >= h + 4 * words).then_some(4 * words)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }

    /// RFC 3711 appendix B.3 key derivation test vectors.
    #[test]
    fn rfc3711_key_derivation() {
        let key = hex("E1F97A0D3E018BE0D64FA32C06DE4139");
        let salt = hex("0EC675AD498AFEEBB6960B3AABE6");
        assert_eq!(derive(&key, &salt, 0, 16), hex("C61E7A93744F39EE10734AFE3FF7A087"));
        assert_eq!(derive(&key, &salt, 2, 14), hex("30CBBC08863D8C85D49DB34A9AE1"));
        assert_eq!(derive(&key, &salt, 1, 20)[..20], hex("CEBE321F6FF7716B6FD4AB49AF256A156D38BAA4")[..]);
    }

    fn rtp(ssrc: u32, seq: u16, ext: bool) -> Vec<u8> {
        let mut p = vec![0x80 | if ext { 0x10 } else { 0 }, 111];
        p.extend_from_slice(&seq.to_be_bytes());
        p.extend_from_slice(&1234u32.to_be_bytes());
        p.extend_from_slice(&ssrc.to_be_bytes());
        if ext {
            p.extend_from_slice(&[0xBE, 0xDE, 0, 1, 0x10, 0xAA, 0, 0]);
        }
        p.extend_from_slice(b"opus frame bytes");
        p
    }

    #[test]
    fn round_trips() {
        for profile in [Profile::AesCm128Sha1_80, Profile::AeadAes128Gcm, Profile::AeadAes256Gcm] {
            let key = vec![7u8; profile.key_len()];
            let salt = vec![9u8; profile.salt_len()];
            let (mut tx, mut rx) = (Context::new(profile, &key, &salt), Context::new(profile, &key, &salt));
            for (seq, ext) in [(65534u16, true), (65535, false), (0, true), (1, false)] {
                let p = rtp(42, seq, ext);
                let s = tx.protect_rtp(&p).unwrap();
                assert_ne!(s[s.len() - 4..], p[p.len() - 4..]);
                assert_eq!(rx.unprotect_rtp(&s).unwrap(), p, "{profile:?} seq {seq}");
                let mut bad = s.clone();
                *bad.last_mut().unwrap() ^= 1;
                assert!(rx.unprotect_rtp(&bad).is_none());
            }
            assert_eq!(rx.rocs[&42].roc, 1);
            let rr = [0x81u8, 201, 0, 1, 0, 0, 0, 42];
            let mut c = rr.to_vec();
            c.extend_from_slice(&[0x81, 206, 0, 2, 0, 0, 0, 42, 0, 0, 0, 7]);
            let s = tx.protect_rtcp(&c).unwrap();
            assert_eq!(rx.unprotect_rtcp(&s).unwrap(), c);
        }
    }

    #[test]
    fn forged_packets_leave_no_state() {
        let profile = Profile::AesCm128Sha1_80;
        let (key, salt) = (vec![7u8; profile.key_len()], vec![9u8; profile.salt_len()]);
        let (mut tx, mut rx) = (Context::new(profile, &key, &salt), Context::new(profile, &key, &salt));
        for ssrc in 0..1000u32 {
            let mut junk = rtp(ssrc, 40000, false);
            junk.extend_from_slice(&[0; 10]);
            assert!(rx.unprotect_rtp(&junk).is_none());
        }
        assert!(rx.rocs.is_empty());
        let p = rtp(42, 7, false);
        assert_eq!(rx.unprotect_rtp(&tx.protect_rtp(&p).unwrap()).unwrap(), p);
        assert_eq!(rx.rocs.len(), 1);
    }

    #[test]
    fn splits_keying_material() {
        let km: Vec<u8> = (0..60).collect();
        let ((ck, cs), (sk, ss)) = split_material(Profile::AesCm128Sha1_80, &km).unwrap();
        assert_eq!((ck[0], sk[0], cs[0], ss[0]), (0, 16, 32, 46));
    }
}
