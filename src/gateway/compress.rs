//! Transport compression: `zlib-stream` and `zstd-stream`.

use flate2::{Compress, Compression, FlushCompress};

pub enum Compressor {
    None,
    Zlib(Box<Compress>),
    Zstd(Box<zstd::stream::raw::Encoder<'static>>),
}

impl Compressor {
    pub fn from_query(name: Option<&str>) -> Result<Self, String> {
        match name {
            None | Some("") => Ok(Self::None),
            Some("zlib-stream") => Ok(Self::Zlib(Box::new(Compress::new(Compression::default(), true)))),
            Some("zstd-stream") => {
                let enc = zstd::stream::raw::Encoder::new(3).map_err(|e| e.to_string())?;
                Ok(Self::Zstd(Box::new(enc)))
            }
            Some(other) => Err(format!("unsupported compression {other}")),
        }
    }

    pub fn is_none(&self) -> bool {
        matches!(self, Self::None)
    }

    /// Compresses one message and flushes, so the client can decode it on arrival.
    pub fn compress(&mut self, input: &[u8]) -> std::io::Result<Vec<u8>> {
        match self {
            Self::None => Ok(input.to_vec()),
            Self::Zlib(c) => {
                let mut out = Vec::with_capacity(input.len() / 2 + 64);
                let start_in = c.total_in();
                loop {
                    let consumed = (c.total_in() - start_in) as usize;
                    if out.capacity() - out.len() < 64 {
                        out.reserve(out.capacity().max(1024));
                    }
                    c.compress_vec(&input[consumed..], &mut out, FlushCompress::Sync)
                        .map_err(std::io::Error::other)?;
                    let consumed = (c.total_in() - start_in) as usize;
                    if consumed == input.len() && out.ends_with(&[0, 0, 0xff, 0xff]) && out.len() < out.capacity() {
                        break;
                    }
                }
                Ok(out)
            }
            Self::Zstd(enc) => {
                use zstd::stream::raw::{InBuffer, Operation, OutBuffer};
                let mut out = Vec::with_capacity(input.len() / 2 + 64);
                let mut inb = InBuffer::around(input);
                let mut chunk = vec![0u8; 16 * 1024];
                while inb.pos() < input.len() {
                    let mut ob = OutBuffer::around(&mut chunk[..]);
                    enc.run(&mut inb, &mut ob)?;
                    let n = ob.pos();
                    out.extend_from_slice(&chunk[..n]);
                }
                loop {
                    let mut ob = OutBuffer::around(&mut chunk[..]);
                    let remaining = enc.flush(&mut ob)?;
                    let n = ob.pos();
                    out.extend_from_slice(&chunk[..n]);
                    if remaining == 0 {
                        break;
                    }
                }
                Ok(out)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;

    #[test]
    fn zlib_stream_messages_decode_in_sequence() {
        let mut c = Compressor::from_query(Some("zlib-stream")).unwrap();
        let mut d = flate2::Decompress::new(true);
        for msg in [&b"{\"op\":10}"[..], &[b'x'; 100_000][..], b"third"] {
            let out = c.compress(msg).unwrap();
            assert!(out.ends_with(&[0, 0, 0xff, 0xff]));
            let mut plain = Vec::with_capacity(msg.len() + 64);
            d.decompress_vec(&out, &mut plain, flate2::FlushDecompress::Sync).unwrap();
            assert_eq!(plain, msg);
        }
    }

    #[test]
    fn zstd_stream_messages_decode_in_sequence() {
        let mut c = Compressor::from_query(Some("zstd-stream")).unwrap();
        let mut all = Vec::new();
        let msgs: Vec<Vec<u8>> = vec![b"hello".to_vec(), vec![b'y'; 50_000], b"bye".to_vec()];
        for m in &msgs {
            all.extend(c.compress(m).unwrap());
        }
        let mut dec = zstd::stream::read::Decoder::new(&all[..]).unwrap();
        let mut plain = Vec::new();
        let _ = dec.read_to_end(&mut plain);
        assert_eq!(plain, msgs.concat());
    }

    #[test]
    fn unknown_compression_is_rejected() {
        assert!(Compressor::from_query(Some("brotli")).is_err());
    }
}
