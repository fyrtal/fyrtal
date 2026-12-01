//! Encryption of everything that leaves for the bucket.
//!
//! AES-256-GCM over chunks of 1 MiB, the "STREAM" construction: each chunk is
//! sealed on its own, with a nonce made of a random prefix chosen per file, the
//! chunk's number and a flag that marks the last chunk. So a file can be
//! written and read without holding it whole, a chunk cannot be moved, swapped
//! or repeated, and a file cut short is noticed, because its last chunk would
//! not carry the flag.
//!
//! ```text
//! "FYRTALE1"  prefix(7)  [ chunk(1 MiB) + tag(16) ]*  [ last chunk(<= 1 MiB) + tag(16) ]
//! ```
//!
//! The key is 32 bytes, given as 64 hexadecimal characters. Whoever holds the
//! bucket and not the key holds nothing readable.

use anyhow::{anyhow, bail, Context, Result};
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM};
use ring::rand::{SecureRandom, SystemRandom};

pub const MAGIC: &[u8; 8] = b"FYRTALE1";
pub const PREFIX: usize = 7;
pub const HEADER: usize = MAGIC.len() + PREFIX;
pub const CHUNK: usize = 1024 * 1024;
pub const TAG: usize = 16;
/// A sealed chunk that is not the last is exactly this long.
pub const RECORD: usize = CHUNK + TAG;

pub fn key_from_hex(hex: &str) -> Result<LessSafeKey> {
    let hex = hex.trim();
    if hex.len() != 64 {
        bail!("the backup key must be 64 hexadecimal characters");
    }
    let bytes: Vec<u8> = (0..32)
        .map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16))
        .collect::<Result<_, _>>()
        .context("the backup key is not hexadecimal")?;
    Ok(LessSafeKey::new(UnboundKey::new(&AES_256_GCM, &bytes).map_err(|_| anyhow!("unusable key"))?))
}

fn nonce(prefix: &[u8; PREFIX], counter: u32, last: bool) -> Nonce {
    let mut n = [0u8; 12];
    n[..PREFIX].copy_from_slice(prefix);
    n[PREFIX..PREFIX + 4].copy_from_slice(&counter.to_be_bytes());
    n[11] = last as u8;
    Nonce::assume_unique_for_key(n)
}

pub struct Sealer {
    key: LessSafeKey,
    prefix: [u8; PREFIX],
    counter: u32,
    done: bool,
}

impl Sealer {
    /// A sealer and the header to write before its chunks.
    pub fn new(key: LessSafeKey) -> Result<(Self, Vec<u8>)> {
        let mut prefix = [0u8; PREFIX];
        SystemRandom::new().fill(&mut prefix).map_err(|_| anyhow!("no randomness available"))?;
        let header = [&MAGIC[..], &prefix].concat();
        Ok((Self { key, prefix, counter: 0, done: false }, header))
    }

    /// Seals one chunk of at most [`CHUNK`] bytes. Every chunk but the last must be full.
    pub fn seal(&mut self, plain: &[u8], last: bool) -> Result<Vec<u8>> {
        if self.done {
            bail!("nothing may follow the last chunk");
        }
        if plain.len() > CHUNK || (!last && plain.len() != CHUNK) {
            bail!("a chunk that is not the last must be exactly {CHUNK} bytes");
        }
        let mut out = plain.to_vec();
        self.key
            .seal_in_place_append_tag(nonce(&self.prefix, self.counter, last), Aad::empty(), &mut out)
            .map_err(|_| anyhow!("cannot encrypt"))?;
        self.counter = self.counter.checked_add(1).ok_or_else(|| anyhow!("the file is too large"))?;
        self.done = last;
        Ok(out)
    }
}

pub struct Opener {
    key: LessSafeKey,
    prefix: [u8; PREFIX],
    counter: u32,
    done: bool,
}

impl Opener {
    pub fn new(key: LessSafeKey, header: &[u8]) -> Result<Self> {
        if header.len() != HEADER || &header[..MAGIC.len()] != MAGIC {
            bail!("this is not a file Fyrtal encrypted");
        }
        let mut prefix = [0u8; PREFIX];
        prefix.copy_from_slice(&header[MAGIC.len()..]);
        Ok(Self { key, prefix, counter: 0, done: false })
    }

    /// Opens one sealed chunk; `last` says whether nothing follows it in the file.
    pub fn open(&mut self, sealed: &[u8], last: bool) -> Result<Vec<u8>> {
        if self.done {
            bail!("the file goes on after its last chunk");
        }
        let mut buf = sealed.to_vec();
        let plain = self
            .key
            .open_in_place(nonce(&self.prefix, self.counter, last), Aad::empty(), &mut buf)
            .map_err(|_| {
                if last {
                    anyhow!("the file is damaged, cut short, or was encrypted with another key")
                } else {
                    anyhow!("the file is damaged or was encrypted with another key")
                }
            })?;
        let len = plain.len();
        buf.truncate(len);
        self.counter += 1;
        self.done = last;
        Ok(buf)
    }

    #[cfg(test)]
    pub fn finished(&self) -> bool {
        self.done
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";

    fn seal_all(data: &[u8]) -> Vec<u8> {
        let (mut s, header) = Sealer::new(key_from_hex(KEY).unwrap()).unwrap();
        let mut out = header;
        let chunks: Vec<&[u8]> = if data.is_empty() { vec![&[]] } else { data.chunks(CHUNK).collect() };
        // A file whose length is a whole number of chunks ends with a full chunk that carries the flag.
        for (i, c) in chunks.iter().enumerate() {
            out.extend(s.seal(c, i + 1 == chunks.len()).unwrap());
        }
        out
    }

    fn open_all(file: &[u8]) -> Result<Vec<u8>> {
        let mut o = Opener::new(key_from_hex(KEY).unwrap(), &file[..HEADER])?;
        let body = &file[HEADER..];
        let records: Vec<&[u8]> = body.chunks(RECORD).collect();
        let mut out = Vec::new();
        for (i, r) in records.iter().enumerate() {
            out.extend(o.open(r, i + 1 == records.len())?);
        }
        if !o.finished() {
            bail!("cut short");
        }
        Ok(out)
    }

    #[test]
    fn what_goes_in_comes_out() {
        for len in [0, 1, 1000, CHUNK - 1, CHUNK, CHUNK + 1, 2 * CHUNK, 3 * CHUNK + 17] {
            let data: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
            assert_eq!(open_all(&seal_all(&data)).unwrap(), data, "{len} bytes");
        }
    }

    #[test]
    fn a_damaged_cut_or_reordered_file_is_refused() {
        let data: Vec<u8> = (0..(2 * CHUNK + 5)).map(|i| (i % 7) as u8).collect();
        let file = seal_all(&data);
        let mut flipped = file.clone();
        flipped[HEADER + 10] ^= 1;
        assert!(open_all(&flipped).is_err(), "a changed byte");
        let cut = &file[..HEADER + 2 * RECORD];
        assert!(open_all(cut).is_err(), "the last chunk taken away");
        let mut swapped = file[..HEADER].to_vec();
        swapped.extend(&file[HEADER + RECORD..HEADER + 2 * RECORD]);
        swapped.extend(&file[HEADER..HEADER + RECORD]);
        swapped.extend(&file[HEADER + 2 * RECORD..]);
        assert!(open_all(&swapped).is_err(), "two chunks swapped");
        let other = "ff0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
        assert!(Opener::new(key_from_hex(other).unwrap(), &file[..HEADER]).unwrap().open(&file[HEADER..HEADER + RECORD], false).is_err());
        assert!(Opener::new(key_from_hex(KEY).unwrap(), b"NOTFYRTAL......").is_err());
    }

    #[test]
    fn keys_are_64_hex_characters() {
        assert!(key_from_hex(KEY).is_ok());
        assert!(key_from_hex("abc").is_err());
        assert!(key_from_hex(&"zz".repeat(32)).is_err());
    }
}
