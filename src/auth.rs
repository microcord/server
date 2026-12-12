//! Tokens and passwords.
//!
//! Tokens keep Discord's three-part shape, `base64(user_id).base64(issued_at).signature`,
//! because clients read the user ID out of the first part.

use base64::engine::general_purpose::{STANDARD_NO_PAD, URL_SAFE_NO_PAD};
use base64::Engine;
use hmac::{Hmac, Mac};
use sha2::Sha256;

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct TokenClaims {
    pub user_id: i64,
    /// Unix milliseconds (seconds in tokens made before 2026-12; see `issued_at_ms`).
    pub issued_at: i64,
}

impl TokenClaims {
    /// When the token was made, in Unix milliseconds. Older tokens carry seconds.
    pub fn issued_at_ms(&self) -> i64 {
        if self.issued_at < 100_000_000_000 {
            self.issued_at.saturating_mul(1000)
        } else {
            self.issued_at
        }
    }
}

/// The `tokens_valid_after` value that ends every token made before `now`. Tokens carry
/// milliseconds, so one made earlier in the same second no longer passes.
pub fn cutoff(now: chrono::DateTime<chrono::Utc>) -> chrono::DateTime<chrono::Utc> {
    chrono::DateTime::from_timestamp_millis(now.timestamp_millis()).unwrap_or(now)
}

pub fn create_token(secret: &str, user_id: i64, issued_at: i64) -> String {
    let p1 = STANDARD_NO_PAD.encode(user_id.to_string());
    let p2 = URL_SAFE_NO_PAD.encode(issued_at.to_string());
    let mut mac = HmacSha256::new_from_slice(secret.as_bytes()).expect("hmac key");
    mac.update(p1.as_bytes());
    mac.update(b".");
    mac.update(p2.as_bytes());
    let sig = URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes());
    format!("{p1}.{p2}.{sig}")
}

/// The id hash of the session a token belongs to (each token is its own session).
pub fn session_hash(token: &str) -> String {
    use sha2::Digest;
    let token = token.strip_prefix("Bot ").or_else(|| token.strip_prefix("Bearer ")).unwrap_or(token).trim();
    let sig = token.rsplit('.').next().unwrap_or(token);
    base64::engine::general_purpose::STANDARD.encode(Sha256::digest(sig.as_bytes()))
}

/// Checks the signature and returns the claims. Callers still check the user
/// exists and that `issued_at` is not before the user's `tokens_valid_after`.
pub fn verify_token(secret: &str, token: &str) -> Option<TokenClaims> {
    let token = token.strip_prefix("Bot ").or_else(|| token.strip_prefix("Bearer ")).unwrap_or(token).trim();
    let mut parts = token.split('.');
    let (p1, p2, p3) = (parts.next()?, parts.next()?, parts.next()?);
    if parts.next().is_some() {
        return None;
    }
    let mut mac = HmacSha256::new_from_slice(secret.as_bytes()).ok()?;
    mac.update(p1.as_bytes());
    mac.update(b".");
    mac.update(p2.as_bytes());
    let sig = URL_SAFE_NO_PAD.decode(p3).ok()?;
    mac.verify_slice(&sig).ok()?;
    let user_id = String::from_utf8(STANDARD_NO_PAD.decode(p1.trim_end_matches('=')).ok()?).ok()?.parse().ok()?;
    let issued_at = String::from_utf8(URL_SAFE_NO_PAD.decode(p2).ok()?).ok()?.parse().ok()?;
    Some(TokenClaims { user_id, issued_at })
}

/// Argon2 takes about 19 MiB and tens of milliseconds per call, so only a few run at
/// once; the rest wait their turn instead of piling up threads and memory.
fn argon2_permits() -> &'static tokio::sync::Semaphore {
    static S: std::sync::OnceLock<tokio::sync::Semaphore> = std::sync::OnceLock::new();
    S.get_or_init(|| tokio::sync::Semaphore::new(std::thread::available_parallelism().map(|n| n.get()).unwrap_or(2).max(2)))
}

pub async fn hash_password(password: String) -> anyhow::Result<String> {
    let _permit = argon2_permits().acquire().await?;
    tokio::task::spawn_blocking(move || {
        use argon2::password_hash::{rand_core::OsRng, PasswordHasher, SaltString};
        let salt = SaltString::generate(&mut OsRng);
        argon2::Argon2::default()
            .hash_password(password.as_bytes(), &salt)
            .map(|h| h.to_string())
            .map_err(|e| anyhow::anyhow!("hash: {e}"))
    })
    .await?
}

pub async fn verify_password(password: String, hash: String) -> bool {
    let Ok(_permit) = argon2_permits().acquire().await else { return false };
    tokio::task::spawn_blocking(move || {
        use argon2::password_hash::{PasswordHash, PasswordVerifier};
        match PasswordHash::new(&hash) {
            Ok(parsed) => argon2::Argon2::default().verify_password(password.as_bytes(), &parsed).is_ok(),
            Err(_) => false,
        }
    })
    .await
    .unwrap_or(false)
}

/// Compares two secrets without stopping at the first difference, so the time
/// taken doesn't reveal how much of a guess was right.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_roundtrip() {
        let t = create_token("s3cret", 175928847299117063, 1_700_000_000);
        // First part decodes to the ID like a real Discord token.
        let first = t.split('.').next().unwrap();
        assert_eq!(String::from_utf8(STANDARD_NO_PAD.decode(first).unwrap()).unwrap(), "175928847299117063");
        let c = verify_token("s3cret", &t).unwrap();
        assert_eq!(c.user_id, 175928847299117063);
        assert_eq!(c.issued_at, 1_700_000_000);
        assert!(verify_token("other", &t).is_none());
        let mut bad = t.clone();
        bad.push('x');
        assert!(verify_token("s3cret", &bad).is_none());
    }

    #[tokio::test]
    async fn password_roundtrip() {
        let h = hash_password("hunter22".into()).await.unwrap();
        assert!(verify_password("hunter22".into(), h.clone()).await);
        assert!(!verify_password("hunter23".into(), h).await);
    }

    #[test]
    fn token_times_are_milliseconds_and_old_ones_still_read() {
        let old = TokenClaims { user_id: 1, issued_at: 1_700_000_000 };
        assert_eq!(old.issued_at_ms(), 1_700_000_000_000);
        let new = TokenClaims { user_id: 1, issued_at: 1_700_000_000_123 };
        assert_eq!(new.issued_at_ms(), 1_700_000_000_123);
        let now = chrono::DateTime::from_timestamp_millis(1_700_000_000_456).unwrap();
        assert!(old.issued_at_ms() < cutoff(now).timestamp_millis());
        assert!(new.issued_at_ms() < cutoff(now).timestamp_millis(), "a token from earlier in the same second is cut off");
    }
}
