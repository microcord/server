//! Fixed-window rate limiting with Discord's response headers.
//!
//! Buckets live in memory per node. A shared (Redis) limiter can implement the
//! same `check` later.

use dashmap::DashMap;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub struct RateLimiter {
    buckets: DashMap<String, (Instant, u32)>,
}

#[derive(Debug, Clone)]
pub struct BucketInfo {
    pub bucket: String,
    pub limit: u32,
    pub remaining: u32,
    pub reset_after: f64,
}

impl RateLimiter {
    pub fn new() -> Self {
        Self { buckets: DashMap::new() }
    }

    /// Counts one request. `Err` carries seconds to wait.
    pub fn check(&self, bucket: &str, key: &str, limit: u32, window: Duration) -> Result<BucketInfo, f64> {
        let now = Instant::now();
        let mut entry = self.buckets.entry(format!("{bucket}:{key}")).or_insert((now, 0));
        if now.duration_since(entry.0) >= window {
            *entry = (now, 0);
        }
        let reset_after = window.saturating_sub(now.duration_since(entry.0)).as_secs_f64();
        if entry.1 >= limit {
            return Err(reset_after.max(0.001));
        }
        entry.1 += 1;
        Ok(BucketInfo {
            bucket: bucket_hash(bucket),
            limit,
            remaining: limit - entry.1,
            reset_after,
        })
    }

    /// Drops idle buckets; run now and then.
    pub fn sweep(&self, older_than: Duration) {
        let now = Instant::now();
        self.buckets.retain(|_, v| now.duration_since(v.0) < older_than);
    }
}

impl Default for RateLimiter {
    fn default() -> Self {
        Self::new()
    }
}

/// Discord exposes an opaque bucket hash; any stable string works.
fn bucket_hash(bucket: &str) -> String {
    use sha2::{Digest, Sha256};
    let d = Sha256::digest(bucket.as_bytes());
    d[..8].iter().map(|b| format!("{b:02x}")).collect()
}

pub fn unix_now_f64() -> f64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs_f64()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn limits_and_resets() {
        let rl = RateLimiter::new();
        let w = Duration::from_millis(50);
        for i in 0..3 {
            let info = rl.check("b", "k", 3, w).unwrap();
            assert_eq!(info.remaining, 2 - i);
        }
        assert!(rl.check("b", "k", 3, w).is_err());
        assert!(rl.check("b", "other", 3, w).is_ok());
        std::thread::sleep(Duration::from_millis(60));
        assert!(rl.check("b", "k", 3, w).is_ok());
    }
}
