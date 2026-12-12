//! Snowflake IDs in Discord's layout: 42 bits of milliseconds since the
//! Discord epoch, 5 bits worker, 5 bits process, 12 bits increment.

use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

pub const DISCORD_EPOCH: u64 = 1_420_070_400_000;

pub struct SnowflakeGen {
    worker: u64,
    process: u64,
    state: Mutex<(u64, u64)>, // (last_ms, increment)
}

impl SnowflakeGen {
    pub fn new(worker: u8, process: u8) -> Self {
        Self {
            worker: (worker & 0x1f) as u64,
            process: (process & 0x1f) as u64,
            state: Mutex::new((0, 0)),
        }
    }

    pub fn next(&self) -> i64 {
        let mut st = self.state.lock().unwrap();
        let mut now = now_ms();
        if now < st.0 {
            // Clock went backwards; keep using the last timestamp.
            now = st.0;
        }
        if now == st.0 {
            st.1 = (st.1 + 1) & 0xfff;
            if st.1 == 0 {
                // Increment space exhausted for this millisecond; wait for the next.
                while now <= st.0 {
                    now = now_ms();
                }
            }
        } else {
            st.1 = 0;
        }
        st.0 = now;
        (((now - DISCORD_EPOCH) << 22) | (self.worker << 17) | (self.process << 12) | st.1) as i64
    }
}

fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_millis() as u64
}

/// Milliseconds since the Unix epoch encoded in a snowflake.
pub fn timestamp_ms(id: i64) -> u64 {
    ((id as u64) >> 22) + DISCORD_EPOCH
}

/// The smallest snowflake for a given Unix timestamp in ms.
pub fn from_timestamp_ms(ms: u64) -> i64 {
    (ms.saturating_sub(DISCORD_EPOCH) << 22) as i64
}

pub fn to_datetime(id: i64) -> chrono::DateTime<chrono::Utc> {
    chrono::DateTime::from_timestamp_millis(timestamp_ms(id) as i64).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_increase_and_decode() {
        let g = SnowflakeGen::new(3, 7);
        let mut last = 0;
        for _ in 0..10_000 {
            let id = g.next();
            assert!(id > last);
            last = id;
        }
        assert_eq!((last as u64 & 0x3E0000) >> 17, 3);
        assert_eq!((last as u64 & 0x1F000) >> 12, 7);
        let ts = timestamp_ms(last);
        assert!(ts > 1_700_000_000_000);
    }

    #[test]
    fn known_id() {
        // Example from the Discord docs.
        assert_eq!(timestamp_ms(175928847299117063), 1462015105796);
    }
}

/// Claims one of the 1024 worker/process pairs with a Postgres advisory lock,
/// held for as long as the returned connection lives.
pub async fn claim_ids(db: &sqlx::PgPool) -> anyhow::Result<(u8, u8, sqlx::pool::PoolConnection<sqlx::Postgres>)> {
    let mut conn = db.acquire().await?;
    for n in 0..1024i64 {
        let got: bool = sqlx::query_scalar("SELECT pg_try_advisory_lock(1684234752, $1::int)").bind(n).fetch_one(&mut *conn).await?;
        if got {
            return Ok(((n / 32) as u8, (n % 32) as u8, conn));
        }
    }
    anyhow::bail!("all 1024 snowflake worker ids are taken")
}
