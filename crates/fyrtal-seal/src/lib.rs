//! Sealing: encryption of values that are stored but must not be readable from
//! where they are stored.
//!
//! The control plane seals CA keys and project keys with its master key, and
//! secret values with their project's key. An agent seals its local copy of
//! secrets with a key that belongs to the host.
//!
//! A sealed value is bound to a *context*, a short text naming what the value is
//! and whom it belongs to. It opens only under the same context, so a value
//! copied into another row or another project's place does not decrypt.

use anyhow::{anyhow, bail, Context, Result};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};

const NONCE_LEN: usize = 24;
const KEY_LEN: usize = 32;

/// A 256-bit key. It encrypts and authenticates; it is never used to sign.
pub struct Key {
    cipher: XChaCha20Poly1305,
    bytes: [u8; KEY_LEN],
}

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn from_hex(text: &str) -> Result<Vec<u8>> {
    if !text.len().is_multiple_of(2) || !text.is_ascii() {
        bail!("not hexadecimal");
    }
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).map_err(|_| anyhow!("not hexadecimal")))
        .collect()
}

fn random<const N: usize>() -> Result<[u8; N]> {
    let mut bytes = [0u8; N];
    getrandom::getrandom(&mut bytes).map_err(|e| anyhow!("no randomness available: {e}"))?;
    Ok(bytes)
}

impl Key {
    fn from_bytes(bytes: [u8; KEY_LEN]) -> Self {
        Self {
            cipher: XChaCha20Poly1305::new_from_slice(&bytes).expect("32 bytes"),
            bytes,
        }
    }

    /// A new random key.
    pub fn generate() -> Result<Self> {
        Ok(Self::from_bytes(random()?))
    }

    /// From 64 hexadecimal characters, that is 32 bytes.
    pub fn from_hex(text: &str) -> Result<Self> {
        let bytes = from_hex(text.trim()).context("the key")?;
        let bytes: [u8; KEY_LEN] = bytes
            .try_into()
            .map_err(|_| anyhow!("the key must be 32 bytes, written as 64 hexadecimal characters"))?;
        Ok(Self::from_bytes(bytes))
    }

    /// The key itself, for storing it sealed under another key or in a private file.
    pub fn to_hex(&self) -> String {
        to_hex(&self.bytes)
    }

    /// Encrypts `plaintext` so that it opens only with this key and this context.
    pub fn seal(&self, plaintext: &[u8], context: &str) -> Result<String> {
        let nonce: [u8; NONCE_LEN] = random()?;
        let ciphertext = self
            .cipher
            .encrypt(XNonce::from_slice(&nonce), Payload { msg: plaintext, aad: context.as_bytes() })
            .map_err(|_| anyhow!("encryption failed"))?;
        Ok(format!("v1.{}.{}", to_hex(&nonce), to_hex(&ciphertext)))
    }

    pub fn open(&self, sealed: &str, context: &str) -> Result<Vec<u8>> {
        let mut parts = sealed.split('.');
        let (Some("v1"), Some(nonce), Some(ciphertext), None) = (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            bail!("not a sealed value");
        };
        let nonce = from_hex(nonce)?;
        if nonce.len() != NONCE_LEN {
            bail!("not a sealed value");
        }
        self.cipher
            .decrypt(XNonce::from_slice(&nonce), Payload { msg: &from_hex(ciphertext)?, aad: context.as_bytes() })
            .map_err(|_| anyhow!("cannot decrypt: wrong key, wrong context or damaged value"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(byte: char) -> Key {
        Key::from_hex(&byte.to_string().repeat(64)).unwrap()
    }

    #[test]
    fn opens_what_it_sealed() {
        let k = key('a');
        let sealed = k.seal(b"private key", "project-ca:p1").unwrap();
        assert!(sealed.starts_with("v1."));
        assert!(!sealed.contains("private"));
        assert_eq!(k.open(&sealed, "project-ca:p1").unwrap(), b"private key");
    }

    #[test]
    fn sealing_twice_gives_different_output() {
        let k = key('a');
        assert_ne!(k.seal(b"x", "c").unwrap(), k.seal(b"x", "c").unwrap());
    }

    #[test]
    fn refuses_another_key_another_context_or_a_changed_value() {
        let k = key('a');
        let sealed = k.seal(b"private key", "project-ca:p1").unwrap();
        assert!(key('b').open(&sealed, "project-ca:p1").is_err());
        assert!(k.open(&sealed, "project-ca:p2").is_err());
        let mut damaged = sealed.clone();
        let last = damaged.pop().unwrap();
        damaged.push(if last == '0' { '1' } else { '0' });
        assert!(k.open(&damaged, "project-ca:p1").is_err());
        assert!(k.open("garbage", "project-ca:p1").is_err());
    }

    #[test]
    fn rejects_keys_of_the_wrong_shape() {
        assert!(Key::from_hex("abcd").is_err());
        assert!(Key::from_hex(&"z".repeat(64)).is_err());
    }

    #[test]
    fn a_generated_key_survives_being_written_down() {
        let k = Key::generate().unwrap();
        let again = Key::from_hex(&k.to_hex()).unwrap();
        let sealed = k.seal(b"value", "c").unwrap();
        assert_eq!(again.open(&sealed, "c").unwrap(), b"value");
        assert_ne!(k.to_hex(), Key::generate().unwrap().to_hex());
    }
}
