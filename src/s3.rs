//! File storage on any S3-compatible object store, signed with AWS Signature V4.
//!
//! Only the five calls dcb needs: put, get, delete, copy (for rename) and list
//! (for sweeping abandoned uploads).

use async_trait::async_trait;
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};

use crate::config::S3Config;
use crate::storage::Storage;

type HmacSha256 = Hmac<Sha256>;

pub struct S3Storage {
    http: reqwest::Client,
    cfg: S3Config,
    /// "https://host[:port]" without a trailing slash.
    base: url::Url,
}

impl S3Storage {
    pub fn new(cfg: &S3Config) -> anyhow::Result<Self> {
        if cfg.endpoint.is_empty() || cfg.bucket.is_empty() {
            anyhow::bail!("cdn.s3.endpoint and cdn.s3.bucket are required when cdn.storage = \"s3\"");
        }
        let base = url::Url::parse(&cfg.endpoint).map_err(|e| anyhow::anyhow!("cdn.s3.endpoint: {e}"))?;
        Ok(Self { http: reqwest::Client::new(), cfg: cfg.clone(), base })
    }

    /// Host header and path for a key (or for the bucket when `key` is None).
    fn locate(&self, key: Option<&str>) -> (String, String) {
        let mut host = self.base.host_str().unwrap_or_default().to_string();
        if let Some(p) = self.base.port() {
            host = format!("{host}:{p}");
        }
        let key_path = key.map(|k| format!("/{}", uri_encode(&format!("{}{k}", self.cfg.prefix), false))).unwrap_or_else(|| "/".into());
        if self.cfg.path_style {
            let path = if key.is_some() { format!("/{}{key_path}", self.cfg.bucket) } else { format!("/{}", self.cfg.bucket) };
            (host, path)
        } else {
            (format!("{}.{host}", self.cfg.bucket), key_path)
        }
    }

    async fn send(&self, method: reqwest::Method, key: Option<&str>, query: &[(&str, String)], extra: &[(&str, String)], body: Vec<u8>) -> anyhow::Result<reqwest::Response> {
        let (host, path) = self.locate(key);
        let now = chrono::Utc::now();
        let signed = sign(&Request {
            method: method.as_str(),
            host: &host,
            path: &path,
            query,
            headers: extra,
            body: &body,
            amz_date: &now.format("%Y%m%dT%H%M%SZ").to_string(),
            region: &self.cfg.region,
            access_key: &self.cfg.access_key,
            secret_key: &self.cfg.secret_key,
        });
        let qs = canonical_query(query);
        let url = format!("{}://{host}{path}{}{qs}", self.base.scheme(), if qs.is_empty() { "" } else { "?" });
        let mut req = self.http.request(method, url).body(body);
        for (k, v) in signed {
            if k != "host" {
                req = req.header(k, v);
            }
        }
        Ok(req.send().await?)
    }

    async fn check(res: reqwest::Response, what: &str) -> anyhow::Result<reqwest::Response> {
        if res.status().is_success() {
            return Ok(res);
        }
        let status = res.status();
        let body = res.text().await.unwrap_or_default();
        anyhow::bail!("s3 {what} failed with {status}: {}", body.chars().take(300).collect::<String>())
    }
}

#[async_trait]
impl Storage for S3Storage {
    async fn put(&self, key: &str, data: &[u8]) -> anyhow::Result<()> {
        let ct = crate::storage::sniff(data).to_string();
        let res = self.send(reqwest::Method::PUT, Some(key), &[], &[("content-type", ct)], data.to_vec()).await?;
        Self::check(res, "put").await.map(|_| ())
    }

    async fn get(&self, key: &str) -> anyhow::Result<Option<Vec<u8>>> {
        let res = self.send(reqwest::Method::GET, Some(key), &[], &[], vec![]).await?;
        if res.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok(None);
        }
        Ok(Some(Self::check(res, "get").await?.bytes().await?.to_vec()))
    }

    async fn delete(&self, key: &str) -> anyhow::Result<()> {
        let res = self.send(reqwest::Method::DELETE, Some(key), &[], &[], vec![]).await?;
        if res.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok(());
        }
        Self::check(res, "delete").await.map(|_| ())
    }

    async fn rename(&self, from: &str, to: &str) -> anyhow::Result<()> {
        let source = format!("/{}/{}", self.cfg.bucket, uri_encode(&format!("{}{from}", self.cfg.prefix), false));
        let res = self.send(reqwest::Method::PUT, Some(to), &[], &[("x-amz-copy-source", source)], vec![]).await?;
        Self::check(res, "copy").await?;
        self.delete(from).await
    }

    async fn sweep(&self, prefix: &str, age: std::time::Duration) -> anyhow::Result<usize> {
        let full = format!("{}{}/", self.cfg.prefix, prefix.trim_end_matches('/'));
        let cutoff = chrono::Utc::now() - chrono::Duration::from_std(age)?;
        let mut token: Option<String> = None;
        let mut n = 0;
        loop {
            let mut q = vec![("list-type", "2".to_string()), ("prefix", full.clone()), ("delimiter", "/".to_string())];
            if let Some(t) = &token {
                q.push(("continuation-token", t.clone()));
            }
            let res = self.send(reqwest::Method::GET, None, &q, &[], vec![]).await?;
            let xml = Self::check(res, "list").await?.text().await?;
            for (key, modified) in list_entries(&xml) {
                let old = chrono::DateTime::parse_from_rfc3339(&modified).map(|t| t < cutoff).unwrap_or(false);
                if let (true, Some(k)) = (old, key.strip_prefix(&self.cfg.prefix)) {
                    self.delete(k).await?;
                    n += 1;
                }
            }
            token = xml_tag(&xml, "NextContinuationToken").map(|s| xml_unescape(&s));
            if token.is_none() || xml_tag(&xml, "IsTruncated").as_deref() != Some("true") {
                return Ok(n);
            }
        }
    }
}

/// (key, last-modified) pairs from a ListObjectsV2 response.
fn list_entries(xml: &str) -> Vec<(String, String)> {
    xml.split("<Contents>")
        .skip(1)
        .filter_map(|c| {
            let c = c.split("</Contents>").next()?;
            Some((xml_unescape(&xml_tag(c, "Key")?), xml_tag(c, "LastModified")?))
        })
        .collect()
}

fn xml_tag(s: &str, tag: &str) -> Option<String> {
    let start = s.find(&format!("<{tag}>"))? + tag.len() + 2;
    let end = s[start..].find(&format!("</{tag}>"))? + start;
    Some(s[start..end].to_string())
}

fn xml_unescape(s: &str) -> String {
    s.replace("&lt;", "<").replace("&gt;", ">").replace("&quot;", "\"").replace("&apos;", "'").replace("&amp;", "&")
}

/// RFC 3986 percent-encoding as SigV4 wants it; `/` stays unless `slash` is set.
fn uri_encode(s: &str, slash: bool) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => out.push(b as char),
            b'/' if !slash => out.push('/'),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

fn canonical_query(q: &[(&str, String)]) -> String {
    let mut pairs: Vec<(String, String)> = q.iter().map(|(k, v)| (uri_encode(k, true), uri_encode(v, true))).collect();
    pairs.sort();
    pairs.iter().map(|(k, v)| format!("{k}={v}")).collect::<Vec<_>>().join("&")
}

struct Request<'a> {
    method: &'a str,
    host: &'a str,
    /// Already URI-encoded.
    path: &'a str,
    query: &'a [(&'a str, String)],
    headers: &'a [(&'a str, String)],
    body: &'a [u8],
    amz_date: &'a str,
    region: &'a str,
    access_key: &'a str,
    secret_key: &'a str,
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn hmac(key: &[u8], data: &str) -> Vec<u8> {
    let mut m = HmacSha256::new_from_slice(key).expect("hmac takes any key");
    m.update(data.as_bytes());
    m.finalize().into_bytes().to_vec()
}

/// Signs a request; returns every header to send, Authorization included.
fn sign(r: &Request) -> Vec<(String, String)> {
    let payload = hex(&Sha256::digest(r.body));
    let mut headers: Vec<(String, String)> = vec![
        ("host".into(), r.host.to_string()),
        ("x-amz-content-sha256".into(), payload.clone()),
        ("x-amz-date".into(), r.amz_date.to_string()),
    ];
    headers.extend(r.headers.iter().map(|(k, v)| (k.to_ascii_lowercase(), v.trim().to_string())));
    headers.sort();
    let canonical_headers: String = headers.iter().map(|(k, v)| format!("{k}:{v}\n")).collect();
    let signed_headers = headers.iter().map(|(k, _)| k.as_str()).collect::<Vec<_>>().join(";");
    let canonical = format!("{}\n{}\n{}\n{canonical_headers}\n{signed_headers}\n{payload}", r.method, r.path, canonical_query(r.query));
    let day = &r.amz_date[..8];
    let scope = format!("{day}/{}/s3/aws4_request", r.region);
    let to_sign = format!("AWS4-HMAC-SHA256\n{}\n{scope}\n{}", r.amz_date, hex(&Sha256::digest(canonical.as_bytes())));
    let k = hmac(format!("AWS4{}", r.secret_key).as_bytes(), day);
    let k = hmac(&k, r.region);
    let k = hmac(&k, "s3");
    let k = hmac(&k, "aws4_request");
    let signature = hex(&hmac(&k, &to_sign));
    headers.push(("authorization".into(), format!("AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={signed_headers}, Signature={signature}", r.access_key)));
    headers
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The GET Object example from AWS's Signature V4 documentation.
    #[test]
    fn matches_aws_example() {
        let h = sign(&Request {
            method: "GET",
            host: "examplebucket.s3.amazonaws.com",
            path: "/test.txt",
            query: &[],
            headers: &[("range", "bytes=0-9".into())],
            body: b"",
            amz_date: "20130524T000000Z",
            region: "us-east-1",
            access_key: "AKIAIOSFODNN7EXAMPLE",
            secret_key: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
        });
        let auth = &h.iter().find(|(k, _)| k == "authorization").unwrap().1;
        assert_eq!(
            auth,
            "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request, SignedHeaders=host;range;x-amz-content-sha256;x-amz-date, Signature=f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41"
        );
    }

    #[test]
    fn list_parsing() {
        let xml = "<ListBucketResult><IsTruncated>false</IsTruncated><Contents><Key>p/a&amp;b</Key><LastModified>2026-01-01T00:00:00.000Z</LastModified></Contents></ListBucketResult>";
        assert_eq!(list_entries(xml), vec![("p/a&b".to_string(), "2026-01-01T00:00:00.000Z".to_string())]);
        assert_eq!(uri_encode("a b/c+d", false), "a%20b/c%2Bd");
    }
}
