//! Lenient booleans for query strings. Clients send `true`, `True`, `1`, `false`, `0`, or nothing.
use serde::{Deserialize, Deserializer};

pub fn parse(s: &str) -> Option<bool> {
    match s.trim().to_ascii_lowercase().as_str() {
        "true" | "1" | "yes" | "on" => Some(true),
        "false" | "0" | "no" | "off" | "" => Some(false),
        _ => None,
    }
}

pub fn opt<'de, D: Deserializer<'de>>(d: D) -> Result<Option<bool>, D::Error> {
    let s: Option<String> = Option::deserialize(d)?;
    match s {
        None => Ok(None),
        Some(s) => parse(&s).map(Some).ok_or_else(|| serde::de::Error::custom(format!("invalid boolean `{s}`"))),
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn variants() {
        for (s, v) in [("true", Some(true)), ("True", Some(true)), ("1", Some(true)), ("0", Some(false)), ("False", Some(false)), ("x", None)] {
            assert_eq!(super::parse(s), v, "{s}");
        }
    }
}
