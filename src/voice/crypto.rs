//! Transport encryption for voice packets: the two AEAD "rtpsize" modes.
//!
//! In both, the RTP header (fixed part, CSRCs and the 4-byte extension header)
//! is authenticated but not encrypted, the payload (including any extension
//! body) is encrypted, and a 32-bit big-endian nonce counter follows the
//! ciphertext. The counter fills the first 4 bytes of the cipher's nonce.

use aes_gcm::Aes256Gcm;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::XChaCha20Poly1305;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Aes256Gcm,
    XChaCha20Poly1305,
}

impl Mode {
    /// Preferred first.
    pub const ALL: [Mode; 2] = [Mode::Aes256Gcm, Mode::XChaCha20Poly1305];

    pub fn name(self) -> &'static str {
        match self {
            Mode::Aes256Gcm => "aead_aes256_gcm_rtpsize",
            Mode::XChaCha20Poly1305 => "aead_xchacha20_poly1305_rtpsize",
        }
    }

    pub fn from_name(s: &str) -> Option<Mode> {
        Self::ALL.into_iter().find(|m| m.name() == s)
    }
}

/// Length of the part of an RTP packet that stays in the clear.
pub fn rtp_header_len(pkt: &[u8]) -> Option<usize> {
    if pkt.len() < 12 || pkt[0] >> 6 != 2 {
        return None;
    }
    let cc = (pkt[0] & 0x0f) as usize;
    let mut len = 12 + 4 * cc;
    if pkt[0] & 0x10 != 0 {
        len += 4;
    }
    (pkt.len() >= len).then_some(len)
}

fn nonce_bytes<const N: usize>(counter: [u8; 4]) -> [u8; N] {
    let mut n = [0u8; N];
    n[..4].copy_from_slice(&counter);
    n
}

/// Decrypts a packet in place of its payload; returns (header length, plaintext).
pub fn open(mode: Mode, key: &[u8; 32], pkt: &[u8]) -> Option<(usize, Vec<u8>)> {
    let h = rtp_header_len(pkt)?;
    if pkt.len() < h + 16 + 4 {
        return None;
    }
    let (aad, rest) = pkt.split_at(h);
    let (ct, counter) = rest.split_at(rest.len() - 4);
    let counter: [u8; 4] = counter.try_into().ok()?;
    let payload = Payload { msg: ct, aad };
    let plain = match mode {
        Mode::Aes256Gcm => Aes256Gcm::new(key.into()).decrypt((&nonce_bytes::<12>(counter)).into(), payload).ok()?,
        Mode::XChaCha20Poly1305 => XChaCha20Poly1305::new(key.into()).decrypt((&nonce_bytes::<24>(counter)).into(), payload).ok()?,
    };
    Some((h, plain))
}

/// Decrypts an RTCP packet, whose clear part is the 8-byte header with the
/// sender's SSRC. Returns the whole packet in the clear.
pub fn open_rtcp(mode: Mode, key: &[u8; 32], pkt: &[u8]) -> Option<Vec<u8>> {
    if pkt.len() < 8 + 16 + 4 {
        return None;
    }
    let (aad, rest) = pkt.split_at(8);
    let (ct, counter) = rest.split_at(rest.len() - 4);
    let counter: [u8; 4] = counter.try_into().ok()?;
    let payload = Payload { msg: ct, aad };
    let plain = match mode {
        Mode::Aes256Gcm => Aes256Gcm::new(key.into()).decrypt((&nonce_bytes::<12>(counter)).into(), payload).ok()?,
        Mode::XChaCha20Poly1305 => XChaCha20Poly1305::new(key.into()).decrypt((&nonce_bytes::<24>(counter)).into(), payload).ok()?,
    };
    let mut out = aad.to_vec();
    out.extend_from_slice(&plain);
    Some(out)
}

/// Encrypts an RTCP packet given in the clear, keeping its first 8 bytes clear.
pub fn seal_rtcp(mode: Mode, key: &[u8; 32], pkt: &[u8], counter: u32) -> Option<Vec<u8>> {
    if pkt.len() < 8 {
        return None;
    }
    seal(mode, key, &pkt[..8], &pkt[8..], counter)
}

/// Builds a packet: the given clear header, the encrypted payload, the counter.
pub fn seal(mode: Mode, key: &[u8; 32], header: &[u8], plain: &[u8], counter: u32) -> Option<Vec<u8>> {
    let c = counter.to_be_bytes();
    let payload = Payload { msg: plain, aad: header };
    let ct = match mode {
        Mode::Aes256Gcm => Aes256Gcm::new(key.into()).encrypt((&nonce_bytes::<12>(c)).into(), payload).ok()?,
        Mode::XChaCha20Poly1305 => XChaCha20Poly1305::new(key.into()).encrypt((&nonce_bytes::<24>(c)).into(), payload).ok()?,
    };
    let mut out = Vec::with_capacity(header.len() + ct.len() + 4);
    out.extend_from_slice(header);
    out.extend_from_slice(&ct);
    out.extend_from_slice(&c);
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_both_modes_with_extension() {
        // Version 2, extension bit, one CSRC.
        let mut header = vec![0x91, 0x78, 0, 1, 0, 0, 0, 2, 0, 0, 0, 7, 0, 0, 0, 9];
        header.extend_from_slice(&[0xbe, 0xde, 0, 1]);
        for mode in Mode::ALL {
            let key = [7u8; 32];
            let pkt = seal(mode, &key, &header, b"\x01\x02\x03\x04opus", 5).unwrap();
            let (h, plain) = open(mode, &key, &pkt).unwrap();
            assert_eq!(h, header.len());
            assert_eq!(plain, b"\x01\x02\x03\x04opus");
            assert!(open(mode, &[8u8; 32], &pkt).is_none());
            let mut bad = pkt.clone();
            bad[2] ^= 1;
            assert!(open(mode, &key, &bad).is_none(), "header is authenticated");
        }
    }
}
