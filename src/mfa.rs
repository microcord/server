//! Two-factor building blocks: TOTP codes, signed tickets and WebAuthn (ES256) checks.
//!
//! Nothing here touches the database; `api::mfa` stores secrets and counts attempts.

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

type HmacSha256 = Hmac<Sha256>;

// ---------- TOTP (RFC 6238, SHA-1, 6 digits, 30 s) ----------

pub fn base32_decode(s: &str) -> Option<Vec<u8>> {
    const ALPHA: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut bits = 0u64;
    let mut n = 0u32;
    let mut out = Vec::new();
    for c in s.chars().filter(|c| !c.is_whitespace() && *c != '=' && *c != '-') {
        let v = ALPHA.iter().position(|a| *a as char == c.to_ascii_uppercase())? as u64;
        bits = (bits << 5) | v;
        n += 5;
        if n >= 8 {
            n -= 8;
            out.push((bits >> n) as u8);
            bits &= (1 << n) - 1;
        }
    }
    Some(out)
}

pub fn totp_at(secret: &[u8], step: u64) -> u32 {
    let mut mac = Hmac::<sha1::Sha1>::new_from_slice(secret).expect("hmac key");
    mac.update(&step.to_be_bytes());
    let h = mac.finalize().into_bytes();
    let off = (h[19] & 0x0f) as usize;
    let bin = ((h[off] as u32 & 0x7f) << 24) | ((h[off + 1] as u32) << 16) | ((h[off + 2] as u32) << 8) | h[off + 3] as u32;
    bin % 1_000_000
}

/// Returns the time step a code matches, one step either side of `now`.
pub fn totp_check(secret: &[u8], code: &str, now: i64) -> Option<u64> {
    let code: u32 = code.trim().replace(' ', "").parse().ok()?;
    let step = (now / 30) as u64;
    [step, step.saturating_sub(1), step + 1].into_iter().find(|s| totp_at(secret, *s) == code)
}

pub fn new_backup_codes() -> Vec<String> {
    const ALPHA: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";
    (0..10)
        .map(|_| (0..8).map(|_| ALPHA[rand::random::<usize>() % ALPHA.len()] as char).collect())
        .collect()
}

/// Backup codes are typed with or without the dash Discord shows in the middle.
pub fn normalize_backup(code: &str) -> String {
    code.chars().filter(|c| c.is_ascii_alphanumeric()).collect::<String>().to_ascii_lowercase()
}

// ---------- Tickets ----------

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Ticket {
    #[serde(rename = "u")]
    pub user_id: i64,
    /// What it's for: "login", "reprompt", "elevated", "webauthn-register", "backup-view", "backup-regen".
    #[serde(rename = "p")]
    pub purpose: String,
    /// Unix seconds.
    #[serde(rename = "e")]
    pub expires: i64,
    #[serde(rename = "n")]
    pub nonce: String,
}

fn ticket_mac(secret: &str, payload: &str) -> HmacSha256 {
    let mut mac = HmacSha256::new_from_slice(secret.as_bytes()).expect("hmac key");
    mac.update(b"dcb-mfa-ticket\0");
    mac.update(payload.as_bytes());
    mac
}

pub fn make_ticket(secret: &str, user_id: i64, purpose: &str, ttl_secs: i64, now: i64) -> String {
    let nonce: [u8; 12] = rand::random();
    let t = Ticket { user_id, purpose: purpose.into(), expires: now + ttl_secs, nonce: URL_SAFE_NO_PAD.encode(nonce) };
    // The first part keeps Discord's habit of starting with base64(user id).
    let p1 = base64::engine::general_purpose::STANDARD_NO_PAD.encode(user_id.to_string());
    let p2 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&t).unwrap());
    let payload = format!("{p1}.{p2}");
    let sig = URL_SAFE_NO_PAD.encode(ticket_mac(secret, &payload).finalize().into_bytes());
    format!("{payload}.{sig}")
}

pub fn read_ticket(secret: &str, ticket: &str, purpose: &str, now: i64) -> Option<Ticket> {
    let (payload, sig) = ticket.trim().rsplit_once('.')?;
    let sig = URL_SAFE_NO_PAD.decode(sig).ok()?;
    ticket_mac(secret, payload).verify_slice(&sig).ok()?;
    let (_, p2) = payload.split_once('.')?;
    let t: Ticket = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(p2).ok()?).ok()?;
    (t.purpose == purpose && t.expires > now).then_some(t)
}

/// A stable id for a ticket, for counting attempts without storing the ticket.
pub fn ticket_hash(ticket: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(ticket.trim().as_bytes()))
}

// ---------- WebAuthn ----------

/// The challenge for a ticket, so the challenge needs no storage.
pub fn challenge_for(secret: &str, ticket: &str) -> String {
    let mut mac = HmacSha256::new_from_slice(secret.as_bytes()).expect("hmac key");
    mac.update(b"dcb-webauthn-challenge\0");
    mac.update(ticket.trim().as_bytes());
    URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes())
}

pub fn creation_options(rp_id: &str, rp_name: &str, user_id: i64, username: &str, display: &str, challenge: &str, exclude: &[String]) -> String {
    json!({"publicKey": {
        "challenge": challenge,
        "rp": {"id": rp_id, "name": rp_name},
        "user": {"id": URL_SAFE_NO_PAD.encode(user_id.to_string()), "name": username, "displayName": display},
        "pubKeyCredParams": [{"type": "public-key", "alg": -7}],
        "timeout": 60000,
        "excludeCredentials": exclude.iter().map(|id| json!({"type": "public-key", "id": id})).collect::<Vec<_>>(),
        "authenticatorSelection": {"userVerification": "preferred", "residentKey": "discouraged"},
        "attestation": "none",
    }})
    .to_string()
}

pub fn request_options(rp_id: &str, challenge: &str, allow: &[String]) -> String {
    json!({"publicKey": {
        "challenge": challenge,
        "timeout": 60000,
        "rpId": rp_id,
        "allowCredentials": allow.iter().map(|id| json!({"type": "public-key", "id": id})).collect::<Vec<_>>(),
        "userVerification": "preferred",
    }})
    .to_string()
}

#[derive(Debug, PartialEq)]
pub struct NewCredential {
    pub cred_id: String,
    /// SEC1 uncompressed P-256 point.
    pub public_key: Vec<u8>,
    pub sign_count: u32,
}

#[derive(Debug, PartialEq)]
pub enum WebauthnError {
    Malformed(&'static str),
    WrongChallenge,
    WrongOrigin,
    WrongRp,
    NotPresent,
    UnsupportedKey,
    BadSignature,
}

fn b64any(s: &str) -> Option<Vec<u8>> {
    let t = s.trim_end_matches('=');
    URL_SAFE_NO_PAD.decode(t).ok().or_else(|| base64::engine::general_purpose::STANDARD_NO_PAD.decode(t).ok()).or_else(|| STANDARD.decode(s).ok())
}

fn field<'a>(v: &'a Value, k: &str) -> Result<&'a str, WebauthnError> {
    v.get(k).and_then(|x| x.as_str()).ok_or(WebauthnError::Malformed("missing field"))
}

/// The origin must be https (or http on localhost) and on the relying party's domain.
fn origin_ok(origin: &str, rp_id: &str, extra: &[String]) -> bool {
    if extra.iter().any(|o| o == origin) {
        return true;
    }
    let Ok(u) = url::Url::parse(origin) else { return false };
    let Some(host) = u.host_str() else { return false };
    let on_domain = host == rp_id || host.ends_with(&format!(".{rp_id}"));
    on_domain && (u.scheme() == "https" || host == "localhost")
}

fn client_data(resp: &Value, kind: &str, challenge: &str, rp_id: &str, origins: &[String]) -> Result<Vec<u8>, WebauthnError> {
    let raw = b64any(field(resp, "clientDataJSON")?).ok_or(WebauthnError::Malformed("clientDataJSON"))?;
    let cd: Value = serde_json::from_slice(&raw).map_err(|_| WebauthnError::Malformed("clientDataJSON"))?;
    if cd["type"] != kind {
        return Err(WebauthnError::Malformed("type"));
    }
    if cd["challenge"].as_str().map(|c| c.trim_end_matches('=')) != Some(challenge) {
        return Err(WebauthnError::WrongChallenge);
    }
    if !origin_ok(cd["origin"].as_str().unwrap_or(""), rp_id, origins) {
        return Err(WebauthnError::WrongOrigin);
    }
    Ok(raw)
}

struct AuthData<'a> {
    flags: u8,
    sign_count: u32,
    rest: &'a [u8],
}

fn auth_data<'a>(d: &'a [u8], rp_id: &str) -> Result<AuthData<'a>, WebauthnError> {
    if d.len() < 37 {
        return Err(WebauthnError::Malformed("authenticator data"));
    }
    if d[..32] != Sha256::digest(rp_id.as_bytes())[..] {
        return Err(WebauthnError::WrongRp);
    }
    let flags = d[32];
    if flags & 0x01 == 0 {
        return Err(WebauthnError::NotPresent);
    }
    Ok(AuthData { flags, sign_count: u32::from_be_bytes([d[33], d[34], d[35], d[36]]), rest: &d[37..] })
}

fn cose_p256(v: &ciborium::Value) -> Result<Vec<u8>, WebauthnError> {
    use ciborium::Value as C;
    let map = v.as_map().ok_or(WebauthnError::UnsupportedKey)?;
    let get = |k: i64| map.iter().find(|(key, _)| key.as_integer().map(i128::from) == Some(k as i128)).map(|(_, v)| v);
    let int = |k: i64| get(k).and_then(|v| v.as_integer()).map(i128::from);
    if int(1) != Some(2) || int(3) != Some(-7) || int(-1) != Some(1) {
        return Err(WebauthnError::UnsupportedKey);
    }
    let (Some(C::Bytes(x)), Some(C::Bytes(y))) = (get(-2), get(-3)) else { return Err(WebauthnError::UnsupportedKey) };
    if x.len() != 32 || y.len() != 32 {
        return Err(WebauthnError::UnsupportedKey);
    }
    let mut out = vec![4u8];
    out.extend_from_slice(x);
    out.extend_from_slice(y);
    p256::ecdsa::VerifyingKey::from_sec1_bytes(&out).map_err(|_| WebauthnError::UnsupportedKey)?;
    Ok(out)
}

/// Checks a `navigator.credentials.create()` result (its `toJSON()` form).
/// Attestation statements are not checked: any authenticator may register.
pub fn verify_registration(credential: &str, challenge: &str, rp_id: &str, origins: &[String]) -> Result<NewCredential, WebauthnError> {
    let cred: Value = serde_json::from_str(credential).map_err(|_| WebauthnError::Malformed("credential"))?;
    let resp = &cred["response"];
    client_data(resp, "webauthn.create", challenge, rp_id, origins)?;
    let att = b64any(field(resp, "attestationObject")?).ok_or(WebauthnError::Malformed("attestationObject"))?;
    let att: ciborium::Value = ciborium::de::from_reader(&att[..]).map_err(|_| WebauthnError::Malformed("attestationObject"))?;
    let ad = att
        .as_map()
        .and_then(|m| m.iter().find(|(k, _)| k.as_text() == Some("authData")))
        .and_then(|(_, v)| v.as_bytes())
        .ok_or(WebauthnError::Malformed("authData"))?;
    let a = auth_data(ad, rp_id)?;
    if a.flags & 0x40 == 0 || a.rest.len() < 18 {
        return Err(WebauthnError::Malformed("no credential data"));
    }
    let id_len = u16::from_be_bytes([a.rest[16], a.rest[17]]) as usize;
    let id = a.rest.get(18..18 + id_len).ok_or(WebauthnError::Malformed("credential id"))?;
    let key: ciborium::Value = ciborium::de::from_reader(&a.rest[18 + id_len..]).map_err(|_| WebauthnError::Malformed("public key"))?;
    Ok(NewCredential { cred_id: URL_SAFE_NO_PAD.encode(id), public_key: cose_p256(&key)?, sign_count: a.sign_count })
}

/// The credential id an assertion names, to look its key up.
pub fn assertion_id(assertion: &str) -> Option<String> {
    let v: Value = serde_json::from_str(assertion).ok()?;
    let id = v.get("rawId").or_else(|| v.get("id"))?.as_str()?;
    Some(URL_SAFE_NO_PAD.encode(b64any(id)?))
}

/// Checks a `navigator.credentials.get()` result against a stored key; returns the new sign count.
pub fn verify_assertion(assertion: &str, public_key: &[u8], stored_count: u32, challenge: &str, rp_id: &str, origins: &[String]) -> Result<u32, WebauthnError> {
    use p256::ecdsa::signature::Verifier;
    let v: Value = serde_json::from_str(assertion).map_err(|_| WebauthnError::Malformed("assertion"))?;
    let resp = &v["response"];
    let cd = client_data(resp, "webauthn.get", challenge, rp_id, origins)?;
    let ad = b64any(field(resp, "authenticatorData")?).ok_or(WebauthnError::Malformed("authenticatorData"))?;
    let a = auth_data(&ad, rp_id)?;
    let sig = b64any(field(resp, "signature")?).ok_or(WebauthnError::Malformed("signature"))?;
    let sig = p256::ecdsa::Signature::from_der(&sig).map_err(|_| WebauthnError::BadSignature)?;
    let key = p256::ecdsa::VerifyingKey::from_sec1_bytes(public_key).map_err(|_| WebauthnError::UnsupportedKey)?;
    let mut msg = ad.clone();
    msg.extend_from_slice(&Sha256::digest(&cd));
    key.verify(&msg, &sig).map_err(|_| WebauthnError::BadSignature)?;
    // A counter that goes backwards means a cloned authenticator; zero means it keeps none.
    if a.sign_count != 0 && a.sign_count <= stored_count {
        return Err(WebauthnError::BadSignature);
    }
    Ok(a.sign_count)
}

/// A software authenticator, for tests and for scripts that exercise the flow.
pub mod soft {
    use super::*;
    use p256::ecdsa::{signature::Signer, Signature, SigningKey};

    pub struct Authenticator {
        pub key: SigningKey,
        pub id: Vec<u8>,
        pub count: u32,
        pub origin: String,
    }

    impl Authenticator {
        pub fn new(origin: &str) -> Self {
            let mut rng = p256::elliptic_curve::rand_core::OsRng;
            Self { key: SigningKey::random(&mut rng), id: rand::random::<[u8; 16]>().to_vec(), count: 0, origin: origin.into() }
        }

        fn client_data(&self, kind: &str, options: &Value) -> Vec<u8> {
            json!({"type": kind, "challenge": options["publicKey"]["challenge"], "origin": self.origin, "crossOrigin": false}).to_string().into_bytes()
        }

        pub fn create(&mut self, options: &str) -> String {
            let o: Value = serde_json::from_str(options).unwrap();
            let rp_id = o["publicKey"]["rp"]["id"].as_str().unwrap();
            let point = self.key.verifying_key().to_encoded_point(false);
            use ciborium::Value as C;
            let cose = C::Map(vec![
                (C::Integer(1.into()), C::Integer(2.into())),
                (C::Integer(3.into()), C::Integer((-7).into())),
                (C::Integer((-1).into()), C::Integer(1.into())),
                (C::Integer((-2).into()), C::Bytes(point.x().unwrap().to_vec())),
                (C::Integer((-3).into()), C::Bytes(point.y().unwrap().to_vec())),
            ]);
            let mut ad = Sha256::digest(rp_id.as_bytes()).to_vec();
            ad.push(0x41);
            ad.extend_from_slice(&self.count.to_be_bytes());
            ad.extend_from_slice(&[0u8; 16]);
            ad.extend_from_slice(&(self.id.len() as u16).to_be_bytes());
            ad.extend_from_slice(&self.id);
            ciborium::ser::into_writer(&cose, &mut ad).unwrap();
            let att = C::Map(vec![
                (C::Text("fmt".into()), C::Text("none".into())),
                (C::Text("attStmt".into()), C::Map(vec![])),
                (C::Text("authData".into()), C::Bytes(ad)),
            ]);
            let mut att_bytes = Vec::new();
            ciborium::ser::into_writer(&att, &mut att_bytes).unwrap();
            let id = URL_SAFE_NO_PAD.encode(&self.id);
            json!({"id": id, "rawId": id, "type": "public-key", "response": {
                "clientDataJSON": URL_SAFE_NO_PAD.encode(self.client_data("webauthn.create", &o)),
                "attestationObject": URL_SAFE_NO_PAD.encode(att_bytes),
            }})
            .to_string()
        }

        pub fn get(&mut self, options: &str) -> String {
            let o: Value = serde_json::from_str(options).unwrap();
            let rp_id = o["publicKey"]["rpId"].as_str().unwrap();
            self.count += 1;
            let mut ad = Sha256::digest(rp_id.as_bytes()).to_vec();
            ad.push(0x01);
            ad.extend_from_slice(&self.count.to_be_bytes());
            let cd = self.client_data("webauthn.get", &o);
            let mut msg = ad.clone();
            msg.extend_from_slice(&Sha256::digest(&cd));
            let sig: Signature = self.key.sign(&msg);
            let id = URL_SAFE_NO_PAD.encode(&self.id);
            json!({"id": id, "rawId": id, "type": "public-key", "response": {
                "clientDataJSON": URL_SAFE_NO_PAD.encode(cd),
                "authenticatorData": URL_SAFE_NO_PAD.encode(ad),
                "signature": URL_SAFE_NO_PAD.encode(sig.to_der().as_bytes()),
                "userHandle": null,
            }})
            .to_string()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn totp_matches_rfc6238() {
        // RFC 6238 appendix B, SHA-1 secret "12345678901234567890", last 6 digits.
        let secret = b"12345678901234567890";
        assert_eq!(totp_at(secret, 59 / 30), 287082);
        assert_eq!(totp_at(secret, 1111111109 / 30), 81804);
        assert_eq!(totp_at(secret, 1234567890 / 30), 5924);
        assert_eq!(base32_decode("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ").unwrap(), secret.to_vec());
        assert_eq!(totp_check(secret, "287082", 59), Some(1));
        assert_eq!(totp_check(secret, "287082", 200), None);
    }

    #[test]
    fn tickets_check_purpose_and_expiry() {
        let t = make_ticket("s", 42, "login", 300, 1000);
        assert_eq!(read_ticket("s", &t, "login", 1200).unwrap().user_id, 42);
        assert!(read_ticket("s", &t, "reprompt", 1200).is_none());
        assert!(read_ticket("s", &t, "login", 1400).is_none());
        assert!(read_ticket("other", &t, "login", 1200).is_none());
    }

    #[test]
    fn webauthn_round_trip() {
        let mut a = soft::Authenticator::new("https://chat.example.org");
        let opts = creation_options("example.org", "dcb", 1, "u", "U", "abc", &[]);
        let cred = verify_registration(&a.create(&opts), "abc", "example.org", &[]).unwrap();
        let req = request_options("example.org", "xyz", std::slice::from_ref(&cred.cred_id));
        let asr = a.get(&req);
        assert_eq!(assertion_id(&asr).unwrap(), cred.cred_id);
        assert_eq!(verify_assertion(&asr, &cred.public_key, 0, "xyz", "example.org", &[]), Ok(1));
        assert_eq!(verify_assertion(&asr, &cred.public_key, 1, "xyz", "example.org", &[]), Err(WebauthnError::BadSignature));
        assert_eq!(verify_assertion(&asr, &cred.public_key, 0, "nope", "example.org", &[]), Err(WebauthnError::WrongChallenge));
        assert_eq!(verify_registration(&a.create(&opts), "abc", "other.org", &[]), Err(WebauthnError::WrongOrigin));
    }
}
