//! Fixed-window rate limiting with Discord's response headers.
//!
//! Buckets live in this process's memory by default. With `rate_limits.store =
//! "postgres"` they live in an unlogged table, so every process behind a load
//! balancer counts against the same limits.

use dashmap::DashMap;
use sqlx::PgPool;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub enum RateLimiter {
    Memory(DashMap<String, (Instant, u32)>),
    Postgres(PgPool),
}

#[derive(Debug, Clone)]
pub struct BucketInfo {
    pub bucket: String,
    pub limit: u32,
    pub remaining: u32,
    pub reset_after: f64,
}

/// One bucket to count a request against.
pub struct Ask<'a> {
    pub bucket: &'a str,
    pub key: &'a str,
    pub limit: u32,
    pub window: Duration,
}

impl RateLimiter {
    pub fn new() -> Self {
        Self::Memory(DashMap::new())
    }

    pub fn from_config(store: &str, db: &PgPool) -> anyhow::Result<Self> {
        match store {
            "memory" | "" => Ok(Self::new()),
            "postgres" => Ok(Self::Postgres(db.clone())),
            other => anyhow::bail!("rate_limits.store must be \"memory\" or \"postgres\", not {other:?}"),
        }
    }

    /// Counts one request against one bucket. `Err` carries seconds to wait.
    pub async fn check(&self, bucket: &str, key: &str, limit: u32, window: Duration) -> Result<BucketInfo, f64> {
        self.check_all(&[Ask { bucket, key, limit, window }]).await.remove(0)
    }

    /// Like `check`, but a request over the limit becomes the API's 429 error, ready for `?`.
    pub async fn enforce(&self, bucket: &str, key: &str, limit: u32, window: Duration) -> Result<(), crate::error::ApiError> {
        self.check(bucket, key, limit, window)
            .await
            .map(|_| ())
            .map_err(|retry_after| crate::error::ApiError::RateLimited { retry_after, global: false })
    }

    /// Counts one request against several buckets in one go (one database round trip).
    pub async fn check_all(&self, asks: &[Ask<'_>]) -> Vec<Result<BucketInfo, f64>> {
        match self {
            Self::Memory(m) => asks.iter().map(|a| memory_check(m, a)).collect(),
            Self::Postgres(db) => match pg_check(db, asks).await {
                Ok(v) => v,
                Err(e) => {
                    // Fail open: a database hiccup shouldn't take the API down.
                    tracing::warn!("rate limit store failed, allowing request: {e}");
                    asks.iter().map(|a| Ok(BucketInfo { bucket: bucket_hash(a.bucket), limit: a.limit, remaining: a.limit.saturating_sub(1), reset_after: a.window.as_secs_f64() })).collect()
                }
            },
        }
    }

    /// Drops idle buckets; run now and then.
    pub async fn sweep(&self, older_than: Duration) {
        match self {
            Self::Memory(m) => {
                let now = Instant::now();
                m.retain(|_, v| now.duration_since(v.0) < older_than);
            }
            Self::Postgres(db) => {
                let r = sqlx::query("DELETE FROM rate_buckets WHERE reset_at < (extract(epoch from clock_timestamp()) * 1000)::bigint - $1")
                    .bind(older_than.as_millis() as i64)
                    .execute(db)
                    .await;
                if let Err(e) = r {
                    tracing::warn!("sweeping rate limit buckets failed: {e}");
                }
            }
        }
    }
}

fn memory_check(m: &DashMap<String, (Instant, u32)>, a: &Ask) -> Result<BucketInfo, f64> {
    let now = Instant::now();
    let mut entry = m.entry(format!("{}:{}", a.bucket, a.key)).or_insert((now, 0));
    if now.duration_since(entry.0) >= a.window {
        *entry = (now, 0);
    }
    let reset_after = a.window.saturating_sub(now.duration_since(entry.0)).as_secs_f64();
    if entry.1 >= a.limit {
        return Err(reset_after.max(0.001));
    }
    entry.1 += 1;
    Ok(BucketInfo { bucket: bucket_hash(a.bucket), limit: a.limit, remaining: a.limit - entry.1, reset_after })
}

async fn pg_check(db: &PgPool, asks: &[Ask<'_>]) -> sqlx::Result<Vec<Result<BucketInfo, f64>>> {
    let keys: Vec<String> = asks.iter().map(|a| format!("{}:{}", a.bucket, a.key)).collect();
    let windows: Vec<i64> = asks.iter().map(|a| a.window.as_millis() as i64).collect();
    // The database clock is the one clock every process shares.
    let rows: Vec<(String, i32, i64, i64)> = sqlx::query_as(
        "WITH now AS (SELECT (extract(epoch from clock_timestamp()) * 1000)::bigint AS ms)
         INSERT INTO rate_buckets AS b (k, reset_at, n)
         SELECT t.k, (SELECT ms FROM now) + t.w, 1 FROM unnest($1::text[], $2::bigint[]) AS t(k, w)
         ON CONFLICT (k) DO UPDATE SET
             n = CASE WHEN b.reset_at <= (SELECT ms FROM now) THEN 1 ELSE b.n + 1 END,
             reset_at = CASE WHEN b.reset_at <= (SELECT ms FROM now) THEN EXCLUDED.reset_at ELSE b.reset_at END
         RETURNING k, n, reset_at, (SELECT ms FROM now)",
    )
    .bind(&keys)
    .bind(&windows)
    .fetch_all(db)
    .await?;
    Ok(asks
        .iter()
        .zip(&keys)
        .map(|(a, k)| {
            let Some((_, n, reset_at, now)) = rows.iter().find(|r| &r.0 == k) else {
                return Ok(BucketInfo { bucket: bucket_hash(a.bucket), limit: a.limit, remaining: a.limit, reset_after: 0.0 });
            };
            let reset_after = ((reset_at - now).max(0) as f64) / 1000.0;
            if *n as u32 > a.limit {
                Err(reset_after.max(0.001))
            } else {
                Ok(BucketInfo { bucket: bucket_hash(a.bucket), limit: a.limit, remaining: a.limit - *n as u32, reset_after })
            }
        })
        .collect())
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

    #[tokio::test]
    async fn limits_and_resets() {
        let rl = RateLimiter::new();
        let w = Duration::from_millis(50);
        for i in 0..3 {
            let info = rl.check("b", "k", 3, w).await.unwrap();
            assert_eq!(info.remaining, 2 - i);
        }
        assert!(rl.check("b", "k", 3, w).await.is_err());
        assert!(rl.check("b", "other", 3, w).await.is_ok());
        tokio::time::sleep(Duration::from_millis(60)).await;
        assert!(rl.check("b", "k", 3, w).await.is_ok());
    }
}
