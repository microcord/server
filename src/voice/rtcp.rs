//! RTCP: the reports and feedback that travel next to the media.
//!
//! The server is the far end of every client's link, so it answers sender
//! reports with receiver reports of its own (loss, jitter, round-trip timing)
//! and does not pass reports between clients. Feedback that asks the sender of
//! a stream to act (NACK for retransmission, PLI and FIR for a new keyframe)
//! goes on to whoever owns the stream it names; congestion feedback (REMB and
//! transport-cc) is about a single link and stops here.

use std::collections::HashMap;
use std::time::Instant;

pub const SR: u8 = 200;
pub const RR: u8 = 201;
pub const RTPFB: u8 = 205;
pub const PSFB: u8 = 206;

/// The SSRC the server puts on the reports it sends.
pub const SERVER_SSRC: u32 = 1;

/// Whether a packet on the media socket is RTCP (RFC 5761 demultiplexing).
pub fn is_rtcp(pkt: &[u8]) -> bool {
    pkt.len() >= 8 && pkt[0] >> 6 == 2 && (192..=223).contains(&pkt[1])
}

fn be32(b: &[u8]) -> u32 {
    u32::from_be_bytes(b[..4].try_into().unwrap())
}

/// The packets of a compound RTCP packet.
pub fn split(compound: &[u8]) -> Vec<&[u8]> {
    let mut out = vec![];
    let mut rest = compound;
    while rest.len() >= 4 && rest[0] >> 6 == 2 {
        let len = (u16::from_be_bytes([rest[2], rest[3]]) as usize + 1) * 4;
        if len > rest.len() {
            break;
        }
        out.push(&rest[..len]);
        rest = &rest[len..];
    }
    out
}

/// The stream a feedback packet is about, if it should reach that stream's
/// sender. FIR names its stream in the FCI; the others in the media SSRC.
pub fn feedback_target(p: &[u8]) -> Option<u32> {
    if p.len() < 12 {
        return None;
    }
    let fmt = p[0] & 0x1f;
    match (p[1], fmt) {
        (RTPFB, 1) => Some(be32(&p[8..])),                  // generic NACK
        (PSFB, 1) => Some(be32(&p[8..])),                   // PLI
        (PSFB, 4) if p.len() >= 16 => Some(be32(&p[12..])), // FIR
        _ => None,
    }
    .filter(|s| *s != 0)
}

/// What a sender report tells us, for the delay fields of our reports.
pub fn sender_report(p: &[u8]) -> Option<(u32, u32)> {
    (p.len() >= 28 && p[1] == SR).then(|| (be32(&p[4..]), be32(&p[10..])))
}

/// Receive statistics for one incoming stream, as RFC 3550 appendix A keeps them.
pub struct RxStats {
    clock_rate: u32,
    base_seq: u32,
    max_seq: u16,
    cycles: u32,
    received: u32,
    expected_prior: u32,
    received_prior: u32,
    jitter: f64,
    last_transit: Option<i64>,
    first_arrival: Instant,
    /// Middle 32 bits of the last sender report's NTP time, and when it came.
    last_sr: Option<(u32, Instant)>,
}

impl RxStats {
    pub fn new(seq: u16, clock_rate: u32, now: Instant) -> Self {
        RxStats {
            clock_rate,
            base_seq: seq as u32,
            max_seq: seq,
            cycles: 0,
            received: 0,
            expected_prior: 0,
            received_prior: 0,
            jitter: 0.0,
            last_transit: None,
            first_arrival: now,
            last_sr: None,
        }
    }

    pub fn on_packet(&mut self, seq: u16, timestamp: u32, now: Instant) {
        let delta = seq.wrapping_sub(self.max_seq);
        if delta != 0 && delta < 0x8000 {
            if seq < self.max_seq {
                self.cycles = self.cycles.wrapping_add(1 << 16);
            }
            self.max_seq = seq;
        }
        self.received += 1;
        let arrival = (now.duration_since(self.first_arrival).as_secs_f64() * self.clock_rate as f64) as i64;
        let transit = arrival - timestamp as i64;
        if let Some(last) = self.last_transit {
            let d = (transit - last).abs() as f64;
            self.jitter += (d - self.jitter) / 16.0;
        }
        self.last_transit = Some(transit);
    }

    pub fn on_sender_report(&mut self, ntp_middle: u32, now: Instant) {
        self.last_sr = Some((ntp_middle, now));
    }

    /// A 24-byte report block, which also starts a new loss interval.
    pub fn report_block(&mut self, ssrc: u32, now: Instant) -> [u8; 24] {
        let ext_max = self.cycles.wrapping_add(self.max_seq as u32);
        let expected = ext_max.wrapping_sub(self.base_seq).wrapping_add(1);
        let lost = expected as i64 - self.received as i64;
        let expected_interval = expected.wrapping_sub(self.expected_prior);
        let received_interval = self.received.wrapping_sub(self.received_prior);
        self.expected_prior = expected;
        self.received_prior = self.received;
        let lost_interval = expected_interval as i64 - received_interval as i64;
        let fraction = if expected_interval == 0 || lost_interval <= 0 { 0 } else { ((lost_interval << 8) / expected_interval as i64).min(255) as u8 };
        let cumulative = lost.clamp(-0x80_0000, 0x7f_ffff) as i32 as u32 & 0xff_ffff;
        let (lsr, dlsr) = match self.last_sr {
            Some((mid, at)) => (mid, (now.duration_since(at).as_secs_f64() * 65536.0) as u32),
            None => (0, 0),
        };
        let mut b = [0u8; 24];
        b[0..4].copy_from_slice(&ssrc.to_be_bytes());
        b[4] = fraction;
        b[5..8].copy_from_slice(&cumulative.to_be_bytes()[1..]);
        b[8..12].copy_from_slice(&ext_max.to_be_bytes());
        b[12..16].copy_from_slice(&(self.jitter as u32).to_be_bytes());
        b[16..20].copy_from_slice(&lsr.to_be_bytes());
        b[20..24].copy_from_slice(&dlsr.to_be_bytes());
        b
    }
}

/// A receiver report from the server covering up to 31 streams.
pub fn receiver_report(blocks: &[[u8; 24]]) -> Vec<u8> {
    let n = blocks.len().min(31);
    let mut out = Vec::with_capacity(8 + 24 * n);
    out.push(0x80 | n as u8);
    out.push(RR);
    out.extend_from_slice(&((1 + 6 * n) as u16).to_be_bytes());
    out.extend_from_slice(&SERVER_SSRC.to_be_bytes());
    for b in &blocks[..n] {
        out.extend_from_slice(b);
    }
    out
}

/// A picture loss indication: asks the sender of `media` for a keyframe.
pub fn pli(sender: u32, media: u32) -> Vec<u8> {
    let mut p = vec![0x81, PSFB, 0, 2];
    p.extend_from_slice(&sender.to_be_bytes());
    p.extend_from_slice(&media.to_be_bytes());
    p
}

/// Receive statistics for every stream a peer sends.
pub type RxTable = HashMap<u32, RxStats>;

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn compound_and_feedback() {
        let rr = receiver_report(&[[0u8; 24]]);
        assert!(is_rtcp(&rr));
        let mut compound = rr.clone();
        compound.extend_from_slice(&pli(9, 1234));
        let mut remb = vec![0x8f, PSFB, 0, 4];
        remb.extend_from_slice(&[0, 0, 0, 9, 0, 0, 0, 0, b'R', b'E', b'M', b'B', 1, 0, 0, 0]);
        compound.extend_from_slice(&remb);
        let parts = split(&compound);
        assert_eq!(parts.len(), 3);
        assert_eq!(parts[0], &rr[..]);
        assert_eq!(feedback_target(parts[0]), None);
        assert_eq!(feedback_target(parts[1]), Some(1234));
        assert_eq!(feedback_target(parts[2]), None, "REMB stays on its link");
        let mut fir = vec![0x84, PSFB, 0, 4, 0, 0, 0, 9, 0, 0, 0, 0];
        fir.extend_from_slice(&77u32.to_be_bytes());
        fir.extend_from_slice(&[1, 0, 0, 0]);
        assert_eq!(feedback_target(&fir), Some(77));
        // RTP with the marker bit and a dynamic payload type is not RTCP.
        assert!(!is_rtcp(&[0x80, 0x80 | 120, 0, 1, 0, 0, 0, 0]));
        assert!(!is_rtcp(&[0x80, 101, 0, 1, 0, 0, 0, 0]));
    }

    #[test]
    fn loss_and_delay_since_sender_report() {
        let t0 = Instant::now();
        let mut s = RxStats::new(65530, 48000, t0);
        for (i, seq) in [65530u16, 65531, 65533, 65534, 65535, 0, 1, 3].into_iter().enumerate() {
            s.on_packet(seq, i as u32 * 960, t0 + Duration::from_millis(20 * i as u64));
        }
        s.on_sender_report(0xabcd_0123, t0);
        let b = s.report_block(42, t0 + Duration::from_millis(500));
        assert_eq!(u32::from_be_bytes(b[0..4].try_into().unwrap()), 42);
        // 65530..=3 is 10 packets with 2 missing.
        assert_eq!(&b[5..8], &[0, 0, 2]);
        assert_eq!(b[4], (2 * 256 / 10) as u8);
        assert_eq!(u32::from_be_bytes(b[8..12].try_into().unwrap()), (1 << 16) + 3);
        assert_eq!(u32::from_be_bytes(b[16..20].try_into().unwrap()), 0xabcd_0123);
        assert_eq!(u32::from_be_bytes(b[20..24].try_into().unwrap()), 32768);
        // A new interval with nothing lost reports no fraction lost.
        s.on_packet(4, 9000, t0 + Duration::from_millis(600));
        assert_eq!(s.report_block(42, t0 + Duration::from_millis(700))[4], 0);
    }
}
