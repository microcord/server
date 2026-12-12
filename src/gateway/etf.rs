//! Erlang External Term Format, as used by the Discord desktop client
//! (`encoding=etf`). Only the subset that maps onto JSON is supported.

use serde_json::{Map, Number, Value};

const VERSION: u8 = 131;
const NEW_FLOAT: u8 = 70;
const SMALL_INT: u8 = 97;
const INT: u8 = 98;
const ATOM: u8 = 100;
const SMALL_TUPLE: u8 = 104;
const LARGE_TUPLE: u8 = 105;
const NIL: u8 = 106;
const STRING: u8 = 107;
const LIST: u8 = 108;
const BINARY: u8 = 109;
const SMALL_BIG: u8 = 110;
const LARGE_BIG: u8 = 111;
const SMALL_ATOM: u8 = 115;
const MAP: u8 = 116;
const ATOM_UTF8: u8 = 118;
const SMALL_ATOM_UTF8: u8 = 119;

#[derive(Debug, thiserror::Error)]
pub enum EtfError {
    #[error("unexpected end of input")]
    Eof,
    #[error("bad version byte")]
    Version,
    #[error("unsupported tag {0}")]
    Tag(u8),
    #[error("invalid utf-8")]
    Utf8,
    #[error("integer too large")]
    BigInt,
    #[error("nested too deeply")]
    Depth,
}

/// Deepest nesting of lists, tuples and maps accepted from a client. Gateway payloads
/// nest a handful of levels; the limit stops a crafted frame from overflowing the stack.
const MAX_DEPTH: u32 = 32;

pub fn encode(v: &Value) -> Vec<u8> {
    let mut out = Vec::with_capacity(256);
    out.push(VERSION);
    enc(v, &mut out);
    out
}

fn enc_atom(s: &str, out: &mut Vec<u8>) {
    let b = s.as_bytes();
    if b.len() < 256 {
        out.push(SMALL_ATOM_UTF8);
        out.push(b.len() as u8);
    } else {
        out.push(ATOM_UTF8);
        out.extend_from_slice(&(b.len() as u16).to_be_bytes());
    }
    out.extend_from_slice(b);
}

fn enc_binary(b: &[u8], out: &mut Vec<u8>) {
    out.push(BINARY);
    out.extend_from_slice(&(b.len() as u32).to_be_bytes());
    out.extend_from_slice(b);
}

fn enc_big(neg: bool, mut mag: u64, out: &mut Vec<u8>) {
    let mut bytes = Vec::with_capacity(8);
    while mag > 0 {
        bytes.push((mag & 0xff) as u8);
        mag >>= 8;
    }
    out.push(SMALL_BIG);
    out.push(bytes.len() as u8);
    out.push(neg as u8);
    out.extend_from_slice(&bytes);
}

fn enc(v: &Value, out: &mut Vec<u8>) {
    match v {
        Value::Null => enc_atom("nil", out),
        Value::Bool(b) => enc_atom(if *b { "true" } else { "false" }, out),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                if (0..=255).contains(&i) {
                    out.push(SMALL_INT);
                    out.push(i as u8);
                } else if i >= i32::MIN as i64 && i <= i32::MAX as i64 {
                    out.push(INT);
                    out.extend_from_slice(&(i as i32).to_be_bytes());
                } else {
                    enc_big(i < 0, i.unsigned_abs(), out);
                }
            } else if let Some(u) = n.as_u64() {
                enc_big(false, u, out);
            } else {
                out.push(NEW_FLOAT);
                out.extend_from_slice(&n.as_f64().unwrap_or(0.0).to_be_bytes());
            }
        }
        Value::String(s) => enc_binary(s.as_bytes(), out),
        Value::Array(a) => {
            if a.is_empty() {
                out.push(NIL);
            } else {
                out.push(LIST);
                out.extend_from_slice(&(a.len() as u32).to_be_bytes());
                for x in a {
                    enc(x, out);
                }
                out.push(NIL);
            }
        }
        Value::Object(m) => {
            out.push(MAP);
            out.extend_from_slice(&(m.len() as u32).to_be_bytes());
            for (k, x) in m {
                enc_atom(k, out);
                enc(x, out);
            }
        }
    }
}

pub fn decode(data: &[u8]) -> Result<Value, EtfError> {
    let mut r = Reader { data, pos: 0, depth: 0 };
    if r.u8()? != VERSION {
        return Err(EtfError::Version);
    }
    r.term()
}

struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
    depth: u32,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], EtfError> {
        let end = self.pos.checked_add(n).ok_or(EtfError::Eof)?;
        let s = self.data.get(self.pos..end).ok_or(EtfError::Eof)?;
        self.pos = end;
        Ok(s)
    }
    fn u8(&mut self) -> Result<u8, EtfError> {
        Ok(self.take(1)?[0])
    }
    fn u16(&mut self) -> Result<usize, EtfError> {
        let b = self.take(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]) as usize)
    }
    fn u32(&mut self) -> Result<usize, EtfError> {
        let b = self.take(4)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]) as usize)
    }
    fn text(&mut self, n: usize) -> Result<String, EtfError> {
        let b = self.take(n)?;
        String::from_utf8(b.to_vec()).or_else(|_| Ok(b.iter().map(|c| *c as char).collect()))
    }

    fn atom(s: String) -> Value {
        match s.as_str() {
            "nil" | "null" => Value::Null,
            "true" => Value::Bool(true),
            "false" => Value::Bool(false),
            _ => Value::String(s),
        }
    }

    fn big(&mut self, n: usize) -> Result<Value, EtfError> {
        let sign = self.u8()?;
        let bytes = self.take(n)?;
        if n > 8 {
            return Err(EtfError::BigInt);
        }
        let mut mag: u64 = 0;
        for (i, b) in bytes.iter().enumerate() {
            mag |= (*b as u64) << (8 * i);
        }
        Ok(if sign == 0 {
            Value::Number(Number::from(mag))
        } else if mag <= i64::MAX as u64 + 1 {
            Value::Number(Number::from((mag as i128).wrapping_neg() as i64))
        } else {
            return Err(EtfError::BigInt);
        })
    }

    fn term(&mut self) -> Result<Value, EtfError> {
        if self.depth >= MAX_DEPTH {
            return Err(EtfError::Depth);
        }
        self.depth += 1;
        let v = self.term_inner();
        self.depth -= 1;
        v
    }

    fn term_inner(&mut self) -> Result<Value, EtfError> {
        let tag = self.u8()?;
        Ok(match tag {
            SMALL_INT => Value::from(self.u8()?),
            INT => {
                let b = self.take(4)?;
                Value::from(i32::from_be_bytes([b[0], b[1], b[2], b[3]]))
            }
            NEW_FLOAT => {
                let b = self.take(8)?;
                let f = f64::from_be_bytes(b.try_into().unwrap());
                Number::from_f64(f).map(Value::Number).unwrap_or(Value::Null)
            }
            SMALL_BIG => {
                let n = self.u8()? as usize;
                self.big(n)?
            }
            LARGE_BIG => {
                let n = self.u32()?;
                self.big(n)?
            }
            ATOM | ATOM_UTF8 => {
                let n = self.u16()?;
                Self::atom(self.text(n)?)
            }
            SMALL_ATOM | SMALL_ATOM_UTF8 => {
                let n = self.u8()? as usize;
                Self::atom(self.text(n)?)
            }
            NIL => Value::Array(vec![]),
            STRING => {
                let n = self.u16()?;
                Value::String(self.text(n)?)
            }
            BINARY => {
                let n = self.u32()?;
                let b = self.take(n)?;
                Value::String(String::from_utf8(b.to_vec()).map_err(|_| EtfError::Utf8)?)
            }
            LIST => {
                let n = self.u32()?;
                let mut v = Vec::with_capacity(n.min(4096));
                for _ in 0..n {
                    v.push(self.term()?);
                }
                // Proper lists end in NIL; keep any other tail as a final element.
                let tail = self.term()?;
                if tail != Value::Array(vec![]) {
                    v.push(tail);
                }
                Value::Array(v)
            }
            SMALL_TUPLE | LARGE_TUPLE => {
                let n = if tag == SMALL_TUPLE { self.u8()? as usize } else { self.u32()? };
                let mut v = Vec::with_capacity(n.min(4096));
                for _ in 0..n {
                    v.push(self.term()?);
                }
                Value::Array(v)
            }
            MAP => {
                let n = self.u32()?;
                let mut m = Map::new();
                for _ in 0..n {
                    let k = match self.term()? {
                        Value::String(s) => s,
                        Value::Null => "nil".into(),
                        other => other.to_string(),
                    };
                    let v = self.term()?;
                    m.insert(k, v);
                }
                Value::Object(m)
            }
            t => return Err(EtfError::Tag(t)),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn round_trip() {
        let v = json!({
            "op": 0,
            "d": {"id": "175928847299117063", "n": -5, "big": 9007199254740993u64, "neg": -3000000000i64,
                  "f": 1.5, "ok": true, "none": null, "list": [1, "a", []], "empty": {}},
            "s": 300,
            "t": "READY",
        });
        assert_eq!(decode(&encode(&v)).unwrap(), v);
    }

    #[test]
    fn decodes_erlpack_style_identify() {
        // {op: 1, d: nil} with binary keys, as erlpack in the client produces.
        let mut b = vec![VERSION, MAP, 0, 0, 0, 2];
        b.extend([BINARY, 0, 0, 0, 2, b'o', b'p', SMALL_INT, 1]);
        b.extend([BINARY, 0, 0, 0, 1, b'd', SMALL_ATOM, 3, b'n', b'i', b'l']);
        assert_eq!(decode(&b).unwrap(), json!({"op": 1, "d": null}));
    }

    #[test]
    fn rejects_deep_nesting() {
        // A million nested one-element tuples used to overflow the stack and abort the process.
        let mut b = vec![VERSION];
        for _ in 0..1_000_000 {
            b.extend([SMALL_TUPLE, 1]);
        }
        b.push(NIL);
        assert!(matches!(decode(&b), Err(EtfError::Depth)));
        let mut ok = vec![VERSION];
        for _ in 0..20 {
            ok.extend([SMALL_TUPLE, 1]);
        }
        ok.push(NIL);
        assert!(decode(&ok).is_ok());
    }

    #[test]
    fn rejects_garbage() {
        assert!(decode(&[1, 2, 3]).is_err());
        assert!(decode(&[VERSION, BINARY, 0, 0, 0, 9]).is_err());
    }
}
