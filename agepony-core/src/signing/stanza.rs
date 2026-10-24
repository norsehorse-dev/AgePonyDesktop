//! AgePony's signature stanza, `agepony.com/sig` (v1, and v2 from AgePony 5.0.1).
//!
//! A port of Android's `signing/SignatureStanza.kt`; the byte-level spec is
//! `docs/SIGNATURE_FORMATS_v2.md`. A signed-and-encrypted file carries its
//! SSHSIG in an extra header stanza, sealed under a key derived from the file
//! key, so plain age ignores it and returns the original bytes, and only someone
//! who can open the file learns who signed it.
//!
//! ```text
//! body = nonce(12) || ChaCha20-Poly1305(HKDF-SHA256(fileKey, "", info), nonce, armored SSHSIG)
//! info = "agepony.com/sig-v1" | "agepony.com/sig-v2"
//! ```
//!
//! v1 signs the plaintext under namespace `agepony`. v2 signs
//! `M = string("agepony.com/sig v2") || string(SHA-512(plaintext)) ||
//! string(SHA-512(R)) || string(name = "")` under `agepony-sig-v2`, where R
//! frames every other header stanza, so re-addressing the file breaks it.

use crate::error::{CoreError, Result};
use age_core::format::Stanza;
use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use hkdf::Hkdf;
use sha2::{Digest, Sha256, Sha512};
use zeroize::Zeroizing;

/// The stanza type.
pub const TYPE: &str = "agepony.com/sig";
/// v1 version argument.
pub const VERSION_V1: &str = "v1";
/// v2 version argument.
pub const VERSION_V2: &str = "v2";
/// SSHSIG namespace of a v2 stanza signature.
pub const NAMESPACE_V2: &str = "agepony-sig-v2";
/// First field of the v2 signed message.
pub const MESSAGE_DOMAIN_V2: &str = "agepony.com/sig v2";

const KEY_INFO_V1: &[u8] = b"agepony.com/sig-v1";
const KEY_INFO_V2: &[u8] = b"agepony.com/sig-v2";
const NONCE_LEN: usize = 12;
const TAG_LEN: usize = 16;
/// Largest armored signature accepted from a stanza (an ML-DSA composite SSHSIG
/// is about 4 KiB armored; this leaves room without inviting abuse).
pub const MAX_SIGNATURE_BYTES: usize = 16 * 1024;

fn derive(file_key: &[u8], info: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
    let hk = Hkdf::<Sha256>::new(Some(&[]), file_key);
    let mut out = Zeroizing::new([0_u8; 32]);
    hk.expand(info, out.as_mut())
        .map_err(|_| CoreError::Signing("HKDF length".to_owned()))?;
    Ok(out)
}

/// SSH wire `string`: big-endian u32 length, then the bytes.
fn put_string(out: &mut Vec<u8>, bytes: &[u8]) {
    let len = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(bytes);
}

fn put_u32(out: &mut Vec<u8>, n: usize) {
    let n = u32::try_from(n).unwrap_or(u32::MAX);
    out.extend_from_slice(&n.to_be_bytes());
}

/// SHA-512 of R: every non-signature stanza of `stanzas`, in order.
#[must_use]
pub fn recipients_digest(stanzas: &[Stanza]) -> [u8; 64] {
    let kept: Vec<&Stanza> = stanzas.iter().filter(|s| s.tag != TYPE).collect();
    let mut r = Vec::new();
    put_u32(&mut r, kept.len());
    for s in kept {
        put_string(&mut r, s.tag.as_bytes());
        put_u32(&mut r, s.args.len());
        for a in &s.args {
            put_string(&mut r, a.as_bytes());
        }
        put_string(&mut r, &s.body);
    }
    Sha512::digest(&r).into()
}

/// The v2 signed message for a plaintext hash and a recipients digest.
#[must_use]
pub fn v2_message(plaintext_sha512: &[u8; 64], recipients_digest: &[u8; 64]) -> Vec<u8> {
    let mut m = Vec::with_capacity(4 + 18 + 4 + 64 + 4 + 64 + 4);
    put_string(&mut m, MESSAGE_DOMAIN_V2.as_bytes());
    put_string(&mut m, plaintext_sha512);
    put_string(&mut m, recipients_digest);
    put_string(&mut m, b""); // original name: always empty for the stanza
    m
}

/// Seal `signature_armored` into a v2 stanza under `file_key`.
///
/// # Errors
///
/// If the random source or the AEAD fails.
pub fn seal_v2(file_key: &[u8], signature_armored: &str) -> Result<Stanza> {
    seal(file_key, KEY_INFO_V2, VERSION_V2, signature_armored)
}

/// Seal a v1 stanza. Only used by tests (to prove v1 files still verify);
/// AgePony writes v2.
///
/// # Errors
///
/// If the random source or the AEAD fails.
pub fn seal_v1(file_key: &[u8], signature_armored: &str) -> Result<Stanza> {
    seal(file_key, KEY_INFO_V1, VERSION_V1, signature_armored)
}

fn seal(file_key: &[u8], info: &[u8], version: &str, armored: &str) -> Result<Stanza> {
    let key = derive(file_key, info)?;
    let mut nonce = [0_u8; NONCE_LEN];
    getrandom::fill(&mut nonce).map_err(|e| CoreError::Signing(format!("random: {e}")))?;
    let cipher = ChaCha20Poly1305::new(&Key::from(*key));
    let sealed = cipher
        .encrypt(&Nonce::from(nonce), armored.as_bytes())
        .map_err(|_| CoreError::Signing("signature stanza seal failed".to_owned()))?;
    let mut body = Vec::with_capacity(NONCE_LEN + sealed.len());
    body.extend_from_slice(&nonce);
    body.extend_from_slice(&sealed);
    Ok(Stanza {
        tag: TYPE.to_owned(),
        args: vec![version.to_owned()],
        body,
    })
}

/// What a header's signature stanza holds.
#[derive(Debug, Clone)]
pub enum Opening {
    /// No signature stanza: the file is unsigned.
    Absent,
    /// A stanza is present but cannot be read. Shown as a failed signature,
    /// never as unsigned.
    Unreadable(String),
    /// The stanza opened.
    Opened {
        /// The armored SSHSIG.
        signature_armored: String,
        /// 1 or 2.
        version: u8,
        /// SHA-512(R) for v2; unused for v1.
        recipients_digest: [u8; 64],
    },
}

/// Open the signature stanza among `stanzas` (the whole parsed header) under
/// `file_key`. The header MAC must already have been checked under that key.
#[must_use]
pub fn open_header(file_key: &[u8], stanzas: &[Stanza]) -> Opening {
    let mut sigs = stanzas.iter().filter(|s| s.tag == TYPE);
    let Some(sig) = sigs.next() else {
        return Opening::Absent;
    };
    if sigs.next().is_some() {
        return Opening::Unreadable("the header has more than one signature stanza".to_owned());
    }
    let (version, info) = match sig.args.first().map(String::as_str) {
        // v1 readers never looked past the first argument; keep that.
        Some(VERSION_V1) => (1_u8, KEY_INFO_V1),
        Some(VERSION_V2) => {
            if sig.args.len() != 1 {
                return Opening::Unreadable(
                    "v2 signature stanza has unexpected arguments".to_owned(),
                );
            }
            (2_u8, KEY_INFO_V2)
        }
        None => return Opening::Unreadable("signature stanza has no version".to_owned()),
        Some(other) => {
            return Opening::Unreadable(format!("unsupported signature stanza version '{other}'"));
        }
    };
    if sig.body.len() < NONCE_LEN + TAG_LEN {
        return Opening::Unreadable("signature stanza body is too short".to_owned());
    }
    let (nonce, sealed) = sig.body.split_at(NONCE_LEN);
    let Ok(nonce) = <[u8; NONCE_LEN]>::try_from(nonce) else {
        return Opening::Unreadable("signature stanza body is too short".to_owned());
    };
    let Ok(key) = derive(file_key, info) else {
        return Opening::Unreadable("key derivation failed".to_owned());
    };
    let cipher = ChaCha20Poly1305::new(&Key::from(*key));
    let Ok(plain) = cipher.decrypt(&Nonce::from(nonce), sealed) else {
        return Opening::Unreadable(
            "signature stanza does not open under this file's key".to_owned(),
        );
    };
    if plain.len() > MAX_SIGNATURE_BYTES {
        return Opening::Unreadable("signature stanza is too large".to_owned());
    }
    let Ok(text) = String::from_utf8(plain) else {
        return Opening::Unreadable("signature stanza is not text".to_owned());
    };
    Opening::Opened {
        signature_armored: text,
        version,
        recipients_digest: if version >= 2 {
            recipients_digest(stanzas)
        } else {
            [0; 64]
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cl(s: &Stanza) -> Stanza {
        Stanza {
            tag: s.tag.clone(),
            args: s.args.clone(),
            body: s.body.clone(),
        }
    }

    /// The spec's test vector (docs/SIGNATURE_FORMATS_v2.md, section 1).
    #[test]
    fn v2_message_matches_the_spec_vector() {
        let stanzas = vec![
            Stanza {
                tag: "X25519".to_owned(),
                args: vec!["AAAA".to_owned()],
                body: (0_u8..32).collect(),
            },
            Stanza {
                tag: TYPE.to_owned(),
                args: vec!["v2".to_owned()],
                body: vec![0; 40],
            },
            Stanza {
                tag: "mlkem768x25519".to_owned(),
                args: vec![],
                body: vec![0x7f; 3],
            },
        ];
        let m = v2_message(&[0x11; 64], &recipients_digest(&stanzas));
        assert_eq!(
            hex::encode(Sha256::digest(&m)),
            "8c7f506293ca9e956acaa380e6ee07f3d613e56e8b181158dbc98a97ed65524f"
        );
    }

    #[test]
    fn seal_and_open_round_trip_both_versions() {
        let fk = [9_u8; 16];
        for (stanza, v) in [
            (seal_v1(&fk, "SIG1").unwrap(), 1),
            (seal_v2(&fk, "SIG2").unwrap(), 2),
        ] {
            match open_header(&fk, &[stanza]) {
                Opening::Opened {
                    version,
                    signature_armored,
                    ..
                } => {
                    assert_eq!(version, v);
                    assert_eq!(signature_armored, format!("SIG{v}"));
                }
                other => panic!("{other:?}"),
            }
        }
    }

    #[test]
    fn a_body_sealed_for_one_version_does_not_open_as_the_other() {
        let fk = [9_u8; 16];
        let mut s = seal_v1(&fk, "SIG").unwrap();
        s.args = vec!["v2".to_owned()];
        assert!(matches!(open_header(&fk, &[s]), Opening::Unreadable(_)));
    }

    #[test]
    fn unreadable_cases_are_never_absent() {
        let fk = [9_u8; 16];
        let good = seal_v2(&fk, "S").unwrap();
        let two = vec![cl(&good), seal_v2(&fk, "S").unwrap()];
        assert!(matches!(open_header(&fk, &two), Opening::Unreadable(_)));

        let mut extra = cl(&good);
        extra.args.push("x".to_owned());
        assert!(matches!(open_header(&fk, &[extra]), Opening::Unreadable(_)));

        let mut none = cl(&good);
        none.args.clear();
        assert!(matches!(open_header(&fk, &[none]), Opening::Unreadable(_)));

        let mut v3 = cl(&good);
        v3.args = vec!["v3".to_owned()];
        assert!(matches!(open_header(&fk, &[v3]), Opening::Unreadable(_)));

        let mut short = cl(&good);
        short.body.truncate(20);
        assert!(matches!(open_header(&fk, &[short]), Opening::Unreadable(_)));

        assert!(matches!(
            open_header(&[1_u8; 16], &[good]),
            Opening::Unreadable(_)
        ));
        assert!(matches!(open_header(&fk, &[]), Opening::Absent));
    }

    #[test]
    fn r_skips_the_signature_stanza_and_covers_everything_else() {
        let a = Stanza {
            tag: "X25519".to_owned(),
            args: vec!["a".to_owned()],
            body: vec![1],
        };
        let b = Stanza {
            tag: "X25519".to_owned(),
            args: vec!["b".to_owned()],
            body: vec![2],
        };
        let sig = seal_v2(&[0; 16], "S").unwrap();
        let with_sig = vec![cl(&a), sig, cl(&b)];
        let without = vec![cl(&a), cl(&b)];
        assert_eq!(recipients_digest(&with_sig), recipients_digest(&without));
        assert_ne!(recipients_digest(&[a]), recipients_digest(&[b]));
    }
}
