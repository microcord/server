//! The UDP side: IP discovery and the packet relay.

use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::sync::Arc;

use super::{crypto, VoiceServer};

const DISCOVERY_LEN: usize = 74;

/// A discovery request: type 1, length 70, then the client's SSRC.
fn discovery_ssrc(pkt: &[u8]) -> Option<u32> {
    (pkt.len() == DISCOVERY_LEN && pkt[0..2] == [0, 1] && pkt[2..4] == [0, 70]).then(|| u32::from_be_bytes(pkt[4..8].try_into().unwrap()))
}

/// The answer: type 2, length 70, SSRC, the address as seen from here, the port.
pub fn discovery_reply(ssrc: u32, from: SocketAddr) -> [u8; DISCOVERY_LEN] {
    let mut out = [0u8; DISCOVERY_LEN];
    out[0..2].copy_from_slice(&[0, 2]);
    out[2..4].copy_from_slice(&[0, 70]);
    out[4..8].copy_from_slice(&ssrc.to_be_bytes());
    let ip = from.ip().to_string();
    let n = ip.len().min(63);
    out[8..8 + n].copy_from_slice(&ip.as_bytes()[..n]);
    out[72..74].copy_from_slice(&from.port().to_be_bytes());
    out
}

pub async fn run(server: Arc<VoiceServer>) {
    let mut buf = vec![0u8; 4096];
    loop {
        let (n, from) = match server.udp.recv_from(&mut buf).await {
            Ok(x) => x,
            Err(e) => {
                tracing::debug!("voice udp receive failed: {e}");
                continue;
            }
        };
        let pkt = &buf[..n];
        if let Some(ssrc) = discovery_ssrc(pkt) {
            if let Some(p) = server.by_ssrc.get(&ssrc).map(|p| p.clone()) {
                *p.addr.lock().unwrap() = Some(from);
                let _ = server.udp.send_to(&discovery_reply(ssrc, from), from).await;
            }
            continue;
        }
        // RTCP (packet types 200 to 204) is not relayed: each side's reports are about its link to us.
        if n < 12 || pkt[0] >> 6 != 2 || (200..=204).contains(&pkt[1]) {
            continue;
        }
        relay(&server, pkt, from).await;
    }
}

async fn relay(server: &VoiceServer, pkt: &[u8], from: SocketAddr) {
    let ssrc = u32::from_be_bytes(pkt[8..12].try_into().unwrap());
    let Some(sender) = server.by_ssrc.get(&ssrc).map(|p| p.clone()) else { return };
    let Some((key, mode)) = *sender.key.lock().unwrap() else { return };
    let Some((h, plain)) = crypto::open(mode, &key, pkt) else { return };
    // Only packets that decrypt with the sender's key may move its address (NAT rebinding).
    *sender.addr.lock().unwrap() = Some(from);
    for o in server.others(&sender) {
        let (Some((okey, omode)), Some(addr)) = (*o.key.lock().unwrap(), *o.addr.lock().unwrap()) else { continue };
        let counter = o.out_nonce.fetch_add(1, Ordering::Relaxed);
        if let Some(out) = crypto::seal(omode, &okey, &pkt[..h], &plain, counter) {
            let _ = server.udp.send_to(&out, addr).await;
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn discovery() {
        let mut req = [0u8; 74];
        req[0..4].copy_from_slice(&[0, 1, 0, 70]);
        req[4..8].copy_from_slice(&42u32.to_be_bytes());
        assert_eq!(super::discovery_ssrc(&req), Some(42));
        let r = super::discovery_reply(42, "10.1.2.3:5555".parse().unwrap());
        assert_eq!(&r[8..16], b"10.1.2.3");
        assert_eq!(u16::from_be_bytes([r[72], r[73]]), 5555);
    }
}
