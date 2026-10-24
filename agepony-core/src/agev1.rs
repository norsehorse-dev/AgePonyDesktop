//! Writing an age v1 file by hand, for the one case the `age` crate cannot do.
//!
//! A v2 signature stanza (`agepony.com/sig v2`) signs a digest over every other
//! stanza in the header. The `age` crate's `Encryptor` appends a random
//! "grease" stanza to every non-scrypt header after the recipients have wrapped
//! the file key, which is after the signature would have to be made, so a file
//! it writes can never carry a v2 signature that verifies. Android and iOS
//! write their own headers and add no grease, so for signed files Desktop does
//! the same, here. Everything else keeps going through the `age` crate.
//!
//! The format is the age v1 spec (age-encryption.org/v1):
//!
//! ```text
//! age-encryption.org/v1
//! -> type arg arg
//! base64 body, 64 columns, last line shorter than 64 (possibly empty)
//! --- base64(HMAC-SHA256(HKDF(ikm = fileKey, salt = "", info = "header"), header up to "---"))
//! nonce (16 random bytes)
//! STREAM(ChaCha20-Poly1305, HKDF(ikm = fileKey, salt = nonce, info = "payload"), 64 KiB chunks)
//! ```
//!
//! Reading is never done here: files written by this module are read back by
//! the `age` crate in the tests, which is the interop proof.

use crate::error::{CoreError, Result};
use age_core::format::Stanza;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD_NO_PAD;
use chacha20poly1305::aead::{AeadInOut, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use hkdf::Hkdf;
use hmac::Mac;
use sha2::Sha256;
use std::io::{self, Write};
use zeroize::Zeroizing;

/// Size of an age file key.
pub const FILE_KEY_SIZE: usize = 16;

/// Plaintext bytes per STREAM chunk.
const CHUNK_SIZE: usize = 64 * 1024;
/// Poly1305 tag size.
const TAG_SIZE: usize = 16;
/// Columns of a wrapped stanza body.
const COLUMNS: usize = 64;

/// A fresh random file key.
///
/// # Errors
///
/// If the OS random source fails.
pub fn new_file_key() -> Result<Zeroizing<[u8; FILE_KEY_SIZE]>> {
    let mut key = Zeroizing::new([0_u8; FILE_KEY_SIZE]);
    getrandom::fill(key.as_mut())
        .map_err(|e| CoreError::BareIo(io::Error::other(format!("random: {e}"))))?;
    Ok(key)
}

fn hkdf32(salt: &[u8], ikm: &[u8], info: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
    let hk = Hkdf::<Sha256>::new(Some(salt), ikm);
    let mut out = Zeroizing::new([0_u8; 32]);
    hk.expand(info, out.as_mut())
        .map_err(|_| CoreError::BareIo(io::Error::other("HKDF length")))?;
    Ok(out)
}

/// Serialize one stanza exactly as the age spec (and `age-core`) does.
fn write_stanza(out: &mut Vec<u8>, stanza: &Stanza) {
    out.extend_from_slice(b"-> ");
    out.extend_from_slice(stanza.tag.as_bytes());
    for arg in &stanza.args {
        out.push(b' ');
        out.extend_from_slice(arg.as_bytes());
    }
    out.push(b'\n');
    let encoded = STANDARD_NO_PAD.encode(&stanza.body);
    let bytes = encoded.as_bytes();
    let mut chunks = bytes.chunks(COLUMNS).peekable();
    let mut last_len = 0;
    while let Some(line) = chunks.next() {
        out.extend_from_slice(line);
        out.push(b'\n');
        last_len = line.len();
        if chunks.peek().is_none() {
            break;
        }
    }
    // The final line must be shorter than 64 columns, so a body whose encoding
    // fills its last line exactly (or an empty body) ends with an empty line.
    if bytes.is_empty() || last_len == COLUMNS {
        out.push(b'\n');
    }
}

/// The full header, MAC line included, for `stanzas` under `file_key`.
///
/// # Errors
///
/// Only if key derivation fails, which it does not for these sizes.
pub fn header(stanzas: &[Stanza], file_key: &[u8; FILE_KEY_SIZE]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    out.extend_from_slice(b"age-encryption.org/v1\n");
    for stanza in stanzas {
        write_stanza(&mut out, stanza);
    }
    out.extend_from_slice(b"---");
    let mac_key = hkdf32(&[], file_key, b"header")?;
    let mut mac = <hmac::Hmac<Sha256> as hmac::KeyInit>::new_from_slice(mac_key.as_ref())
        .map_err(|_| CoreError::BareIo(io::Error::other("HMAC key")))?;
    mac.update(&out);
    let tag = mac.finalize().into_bytes();
    out.push(b' ');
    out.extend_from_slice(STANDARD_NO_PAD.encode(tag).as_bytes());
    out.push(b'\n');
    Ok(out)
}

/// A STREAM payload writer. Write plaintext into it, then call
/// [`PayloadWriter::finish`]; dropping it unfinished leaves a truncated file,
/// which the caller's partial-output guard deletes.
pub struct PayloadWriter<W: Write> {
    inner: W,
    cipher: ChaCha20Poly1305,
    counter: u128,
    buf: Zeroizing<Vec<u8>>,
}

impl<W: Write> PayloadWriter<W> {
    /// Start a payload: writes the 16-byte nonce to `inner` and derives the
    /// payload key from it.
    ///
    /// # Errors
    ///
    /// I/O on `inner`, or the random source.
    pub fn new(mut inner: W, file_key: &[u8; FILE_KEY_SIZE]) -> Result<Self> {
        let mut nonce = [0_u8; 16];
        getrandom::fill(&mut nonce)
            .map_err(|e| CoreError::BareIo(io::Error::other(format!("random: {e}"))))?;
        inner.write_all(&nonce)?;
        let key = hkdf32(&nonce, file_key, b"payload")?;
        let cipher = ChaCha20Poly1305::new(&Key::from(*key));
        Ok(Self {
            inner,
            cipher,
            counter: 0,
            buf: Zeroizing::new(Vec::with_capacity(CHUNK_SIZE + TAG_SIZE)),
        })
    }

    fn seal_chunk(&mut self, last: bool) -> io::Result<()> {
        // 11-byte big-endian counter, then the last-chunk flag.
        if self.counter >= (1_u128 << 88) {
            return Err(io::Error::other("age STREAM counter overflow"));
        }
        let mut nonce = [0_u8; 12];
        let ctr = self.counter.to_be_bytes();
        if let (Some(dst), Some(src)) = (nonce.get_mut(0..11), ctr.get(5..16)) {
            dst.copy_from_slice(src);
        }
        if let Some(flag) = nonce.get_mut(11) {
            *flag = u8::from(last);
        }
        self.cipher
            .encrypt_in_place(&Nonce::from(nonce), &[], &mut *self.buf)
            .map_err(|_| io::Error::other("age STREAM seal failed"))?;
        self.inner.write_all(&self.buf)?;
        self.buf.clear();
        self.counter += 1;
        Ok(())
    }

    /// Seal the final chunk and return the inner writer.
    ///
    /// # Errors
    ///
    /// I/O on the inner writer.
    pub fn finish(mut self) -> io::Result<W> {
        self.seal_chunk(true)?;
        // No flush here. The caller flushes once it has finished any armor
        // around this writer: age 0.12.1's armor writer miscounts columns if
        // flushed mid-stream (its flush adds already-counted bytes to the line
        // position again), which leaves a 65-column line and an unreadable
        // file. age's own encryptor never flushes before finish either.
        Ok(self.inner)
    }
}

impl<W: Write> Write for PayloadWriter<W> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        let mut rest = data;
        while !rest.is_empty() {
            // A full chunk is only sealed once more data arrives, because the
            // last chunk carries a flag and a full last chunk is legal.
            if self.buf.len() == CHUNK_SIZE {
                self.seal_chunk(false)?;
            }
            let room = CHUNK_SIZE - self.buf.len();
            let take = room.min(rest.len());
            let (now, later) = rest.split_at(take);
            self.buf.extend_from_slice(now);
            rest = later;
        }
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use age::secrecy::ExposeSecret as _;
    use age_core::format::FileKey;

    fn write_file(plaintext: &[u8], recipient: &dyn age::Recipient) -> Vec<u8> {
        let fk = new_file_key().unwrap();
        let file_key = FileKey::new(Box::new(*fk));
        let (stanzas, _) = recipient.wrap_file_key(&file_key).unwrap();
        let mut out = header(&stanzas, file_key.expose_secret()).unwrap();
        let mut w = PayloadWriter::new(&mut out, file_key.expose_secret()).unwrap();
        w.write_all(plaintext).unwrap();
        w.finish().unwrap();
        out
    }

    fn read_back(file: &[u8], id: &dyn age::Identity) -> Vec<u8> {
        let d = age::Decryptor::new(file).unwrap();
        let mut r = d.decrypt(std::iter::once(id)).unwrap();
        let mut out = Vec::new();
        std::io::Read::read_to_end(&mut r, &mut out).unwrap();
        out
    }

    /// Sizes around every chunk boundary, including empty and exactly one
    /// full chunk, which have their own rules in the spec.
    #[test]
    fn the_age_crate_reads_what_we_write_at_every_boundary() {
        let id = age::x25519::Identity::generate();
        let r = id.to_public();
        for len in [
            0,
            1,
            CHUNK_SIZE - 1,
            CHUNK_SIZE,
            CHUNK_SIZE + 1,
            2 * CHUNK_SIZE,
            2 * CHUNK_SIZE + 7,
        ] {
            let plaintext: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
            let file = write_file(&plaintext, &r);
            assert_eq!(read_back(&file, &id), plaintext, "len {len}");
        }
    }

    #[test]
    fn bodies_that_fill_their_last_line_get_an_empty_line() {
        // 48 bytes encode to exactly 64 base64 characters.
        let s = Stanza {
            tag: "t".to_owned(),
            args: vec![],
            body: vec![0; 48],
        };
        let mut out = Vec::new();
        write_stanza(&mut out, &s);
        assert!(out.ends_with(b"\n\n"));
        // And age-core parses it back to the same stanza.
        let (_, parsed) = age_core::format::read::age_stanza(&out).unwrap();
        assert_eq!(Stanza::from(parsed), s);

        let s = Stanza {
            tag: "t".to_owned(),
            args: vec!["a".to_owned()],
            body: vec![],
        };
        let mut out = Vec::new();
        write_stanza(&mut out, &s);
        let (_, parsed) = age_core::format::read::age_stanza(&out).unwrap();
        assert_eq!(Stanza::from(parsed), s);
    }

    #[test]
    fn a_tampered_header_fails_the_mac() {
        let id = age::x25519::Identity::generate();
        let mut file = write_file(b"x", &id.to_public());
        // Flip a byte in the version line's neighbourhood: the stanza arg.
        file[30] ^= 1;
        let d = age::Decryptor::new(&file[..]);
        let opened = d.and_then(|d| {
            d.decrypt(std::iter::once(&id as &dyn age::Identity))
                .map(|_| ())
        });
        assert!(opened.is_err());
    }
}
