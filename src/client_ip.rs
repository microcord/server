//! Works out which address a request really came from.
//!
//! `X-Forwarded-For` is written by whoever sends the request, so it only counts when the
//! connection comes from a proxy listed in `rate_limits.trusted_proxies`. The address is
//! then the right-most entry that isn't one of those proxies; anything to its left could
//! have been made up by the client.

use std::net::{IpAddr, SocketAddr};

use axum::extract::ConnectInfo;
use axum::http::{Extensions, HeaderMap};

/// One trusted proxy: an address, or a network written as `address/prefix`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Net {
    addr: IpAddr,
    prefix: u8,
}

impl Net {
    pub fn parse(s: &str) -> Option<Net> {
        let (a, p) = match s.trim().split_once('/') {
            Some((a, p)) => (a, Some(p)),
            None => (s.trim(), None),
        };
        let addr: IpAddr = a.parse().ok()?;
        let max = if addr.is_ipv4() { 32 } else { 128 };
        let prefix = match p {
            Some(p) => p.parse::<u8>().ok().filter(|p| *p <= max)?,
            None => max,
        };
        Some(Net { addr, prefix })
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        let ip = canonical(ip);
        match (canonical(self.addr), ip) {
            (IpAddr::V4(n), IpAddr::V4(i)) => {
                let mask = if self.prefix == 0 { 0 } else { u32::MAX << (32 - self.prefix.min(32)) };
                u32::from(n) & mask == u32::from(i) & mask
            }
            (IpAddr::V6(n), IpAddr::V6(i)) => {
                let mask = if self.prefix == 0 { 0 } else { u128::MAX << (128 - self.prefix.min(128)) };
                u128::from(n) & mask == u128::from(i) & mask
            }
            _ => false,
        }
    }
}

fn canonical(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
        v4 => v4,
    }
}

/// Parses the configured proxy list, skipping (and logging) entries that aren't addresses.
pub fn parse_trusted(list: &[String]) -> Vec<Net> {
    list.iter()
        .filter_map(|s| {
            let n = Net::parse(s);
            if n.is_none() {
                tracing::warn!("ignoring rate_limits.trusted_proxies entry {s:?}: not an address or network");
            }
            n
        })
        .collect()
}

/// The client's address: the socket peer, or with a trusted proxy in front, the
/// right-most untrusted `X-Forwarded-For` entry.
pub fn resolve(headers: &HeaderMap, peer: Option<IpAddr>, trusted: &[Net]) -> Option<IpAddr> {
    let peer = canonical(peer?);
    if !trusted.iter().any(|n| n.contains(peer)) {
        return Some(peer);
    }
    let mut hops: Vec<IpAddr> = headers
        .get_all("x-forwarded-for")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .filter_map(|s| s.trim().parse::<IpAddr>().ok())
        .map(canonical)
        .collect();
    while let Some(ip) = hops.pop() {
        if !trusted.iter().any(|n| n.contains(ip)) {
            return Some(ip);
        }
    }
    Some(peer)
}

/// The peer address axum recorded for this connection, if the server was started with
/// connect info.
pub fn peer(ext: &Extensions) -> Option<IpAddr> {
    ext.get::<ConnectInfo<SocketAddr>>().map(|c| c.0.ip())
}

/// The client's address as text, for rate-limit keys and session records; "unknown" when
/// the server can't tell.
pub fn key(headers: &HeaderMap, ext: &Extensions, trusted: &[Net]) -> String {
    resolve(headers, peer(ext), trusted).map(|ip| ip.to_string()).unwrap_or_else(|| "unknown".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn h(xff: &str) -> HeaderMap {
        let mut m = HeaderMap::new();
        m.insert("x-forwarded-for", xff.parse().unwrap());
        m
    }

    #[test]
    fn ignores_forwarded_for_from_untrusted_peers() {
        let peer: IpAddr = "203.0.113.9".parse().unwrap();
        assert_eq!(resolve(&h("1.2.3.4"), Some(peer), &[]), Some(peer));
    }

    #[test]
    fn takes_right_most_untrusted_hop() {
        let trusted = parse_trusted(&["10.0.0.0/8".into(), "::1".into()]);
        let peer: IpAddr = "10.1.2.3".parse().unwrap();
        // The client wrote "6.6.6.6" itself; the proxy appended the real address.
        assert_eq!(resolve(&h("6.6.6.6, 198.51.100.7, 10.9.9.9"), Some(peer), &trusted), Some("198.51.100.7".parse().unwrap()));
        assert_eq!(resolve(&HeaderMap::new(), Some(peer), &trusted), Some(peer));
        assert_eq!(resolve(&h("::ffff:198.51.100.7"), Some("::1".parse().unwrap()), &trusted), Some("198.51.100.7".parse().unwrap()));
    }

    #[test]
    fn parses_networks() {
        assert!(Net::parse("192.168.0.0/16").unwrap().contains("192.168.4.4".parse().unwrap()));
        assert!(!Net::parse("192.168.0.0/16").unwrap().contains("192.169.0.1".parse().unwrap()));
        assert!(Net::parse("fd00::/8").unwrap().contains("fd12::1".parse().unwrap()));
        assert!(Net::parse("0.0.0.0/0").unwrap().contains("8.8.8.8".parse().unwrap()));
        assert!(Net::parse("1.2.3.4/33").is_none());
        assert!(Net::parse("nope").is_none());
    }
}
