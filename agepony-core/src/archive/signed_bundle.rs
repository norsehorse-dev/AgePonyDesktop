//! The AgePony "signed bundle": a small USTAR archive carrying a payload
//! together with a detached SSHSIG over it, so an encrypt-and-sign produces a
//! single `.age` file. The whole bundle is age-encrypted (sign-then-encrypt),
//! which keeps the signer's identity hidden inside the ciphertext.
//!
//! A direct port of Android's `archive/SignedBundle.kt`. Entry order:
//!
//! ```text
//! .agepony-signed  — marker + manifest ("agepony-signed/2\nname=<original>\n")
//! payload          — the original file bytes
//! payload.sig      — the armored SSHSIG
//! ```
//!
//! v1 (`agepony-signed/1`) signs the payload under namespace `agepony`. v2
//! (`agepony-signed/2`, AgePony 5.0.1 and Desktop 3.0.0) signs
//! `string("agepony.com/bundle v2") || string(manifest) || string(SHA-512(payload))`
//! under `agepony-bundle-v2`, so renaming the file breaks it
//! (`docs/SIGNATURE_FORMATS_v2.md` section 2). Writers produce v2; readers
//! accept both and say which.
//!
//! [`parse`] returns `None` for anything that is not a signed bundle — plain
//! files (not a tar) and ordinary multi-file bundles (a tar whose first entry is
//! not the marker) — so the decrypt path can safely probe every decrypted output.

use super::tar::{self, Entry};
use crate::error::{CoreError, Result};

const MARKER: &str = ".agepony-signed";
const PAYLOAD: &str = "payload";
const SIGNATURE: &str = "payload.sig";
const VERSION_LINE: &str = "agepony-signed/1";
const VERSION_LINE_V2: &str = "agepony-signed/2";

/// SSHSIG namespace of a v2 bundle signature.
pub const NAMESPACE_V2: &str = "agepony-bundle-v2";
/// First field of the v2 signed message.
pub const MESSAGE_DOMAIN_V2: &str = "agepony.com/bundle v2";
/// Readers cap the manifest entry at this size.
pub const MAX_MANIFEST: u64 = 4096;
/// Readers cap the signature entry at this size.
pub const MAX_SIGNATURE: u64 = 8192;

/// A parsed signed bundle.
#[derive(Debug, Clone)]
pub struct Parsed {
    /// The original file name recorded in the manifest.
    pub name: String,
    /// The payload bytes (what was signed).
    pub payload: Vec<u8>,
    /// The armored SSHSIG over the payload.
    pub signature_armored: String,
    /// 1 or 2.
    pub version: u8,
    /// The exact manifest bytes (a v2 signature covers them).
    pub manifest: Vec<u8>,
}

impl Parsed {
    /// Verify the bundle's signature.
    #[must_use]
    pub fn check(&self) -> crate::decrypt::SignatureCheck {
        let digests = crate::signing::MessageDigests::of(&self.payload);
        check(
            self.version,
            &self.manifest,
            &self.name,
            &self.signature_armored,
            &digests,
        )
    }
}

/// What [`parse_stream`] returns: everything needed to verify, with the
/// payload already written out.
#[derive(Debug, Clone)]
pub struct StreamParsed {
    /// The recorded file name.
    pub name: String,
    /// The armored SSHSIG.
    pub signature_armored: String,
    /// 1 or 2.
    pub version: u8,
    /// The exact manifest bytes.
    pub manifest: Vec<u8>,
    /// Digests of the payload as it streamed past.
    pub digests: crate::signing::MessageDigests,
}

impl StreamParsed {
    /// Verify the bundle's signature.
    #[must_use]
    pub fn check(&self) -> crate::decrypt::SignatureCheck {
        check(
            self.version,
            &self.manifest,
            &self.name,
            &self.signature_armored,
            &self.digests,
        )
    }
}

fn check(
    version: u8,
    manifest: &[u8],
    name: &str,
    signature_armored: &str,
    digests: &crate::signing::MessageDigests,
) -> crate::decrypt::SignatureCheck {
    use crate::decrypt::{SignatureCheck, SignedFormat};
    let sig = signature_armored.as_bytes();
    let (verdict, format) = if version >= 2 {
        let m = v2_message(manifest, &digests.sha512);
        (
            crate::signing::verify_detached(sig, &m, NAMESPACE_V2),
            SignedFormat::BundleV2 {
                name: name.to_owned(),
            },
        )
    } else {
        (
            crate::signing::verify_digests(sig, digests, crate::signing::NAMESPACE),
            SignedFormat::BundleV1 {
                name: name.to_owned(),
            },
        )
    };
    match verdict {
        Ok(verdict) => SignatureCheck::Checked { verdict, format },
        Err(_) => SignatureCheck::Unreadable(
            "the signed bundle does not hold a valid SSH signature".to_owned(),
        ),
    }
}

/// The v2 manifest for `original_name`.
#[must_use]
pub fn manifest_v2(original_name: &str) -> Vec<u8> {
    format!("{VERSION_LINE_V2}\nname={}\n", sanitize_name(original_name)).into_bytes()
}

/// The v2 signed message over `manifest` and SHA-512(payload).
#[must_use]
pub fn v2_message(manifest: &[u8], payload_sha512: &[u8; 64]) -> Vec<u8> {
    fn put(out: &mut Vec<u8>, b: &[u8]) {
        let len = u32::try_from(b.len()).unwrap_or(u32::MAX);
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(b);
    }
    let mut m = Vec::new();
    put(&mut m, MESSAGE_DOMAIN_V2.as_bytes());
    put(&mut m, manifest);
    put(&mut m, payload_sha512);
    m
}

/// Build a v2 bundle in memory (text and small payloads).
///
/// # Errors
///
/// Whatever [`tar::create`] returns for an oversized entry.
pub fn build_v2(original_name: &str, payload: &[u8], signature_armored: &str) -> Result<Vec<u8>> {
    tar::create(&[
        Entry {
            name: MARKER.to_owned(),
            data: manifest_v2(original_name),
        },
        Entry {
            name: PAYLOAD.to_owned(),
            data: payload.to_vec(),
        },
        Entry {
            name: SIGNATURE.to_owned(),
            data: signature_armored.as_bytes().to_vec(),
        },
    ])
}

/// Stream a v2 bundle to `out`: the payload is copied from `payload` (exactly
/// `payload_size` bytes) and hashed again on the way through; returns that
/// SHA-512 so the caller can check it matches what was signed. Byte-identical
/// to [`build_v2`] for the same inputs.
///
/// # Errors
///
/// I/O, a short payload, or an oversized entry.
pub fn write_stream_v2(
    out: &mut dyn std::io::Write,
    manifest: &[u8],
    payload: &mut dyn std::io::Read,
    payload_size: u64,
    signature_armored: &str,
) -> Result<[u8; 64]> {
    use sha2::Digest as _;
    let zeros = [0_u8; tar::BLOCK];
    let entry = |out: &mut dyn std::io::Write, name: &str, data: &[u8]| -> Result<()> {
        out.write_all(&tar::header(name, data.len() as u64, 0)?)?;
        out.write_all(data)?;
        out.write_all(
            zeros
                .get(..tar::padding(data.len() as u64))
                .unwrap_or_default(),
        )?;
        Ok(())
    };
    entry(out, MARKER, manifest)?;
    out.write_all(&tar::header(PAYLOAD, payload_size, 0)?)?;
    let mut hasher = sha2::Sha512::new();
    let mut left = payload_size;
    let mut buf = zeroize::Zeroizing::new(vec![0_u8; crate::CHUNK]);
    while left > 0 {
        let want = usize::try_from(left.min(buf.len() as u64)).unwrap_or(crate::CHUNK);
        let slice = buf.get_mut(..want).unwrap_or_default();
        let n = payload.read(slice)?;
        if n == 0 {
            return Err(CoreError::SignedFile(
                "the file got shorter while it was being signed".to_owned(),
            ));
        }
        let got = slice.get(..n).unwrap_or_default();
        out.write_all(got)?;
        hasher.update(got);
        left -= n as u64;
    }
    out.write_all(zeros.get(..tar::padding(payload_size)).unwrap_or_default())?;
    entry(out, SIGNATURE, signature_armored.as_bytes())?;
    out.write_all(&zeros)?;
    out.write_all(&zeros)?;
    Ok(hasher.finalize().into())
}

/// Whether the file at `path` starts like a signed bundle: a valid tar header
/// whose entry is the marker, and a manifest that starts `agepony-signed/`.
#[must_use]
pub fn sniff_file(path: &std::path::Path) -> bool {
    use std::io::Read as _;
    let Ok(mut f) = std::fs::File::open(path) else {
        return false;
    };
    let mut head = vec![0_u8; tar::BLOCK + 16];
    let mut filled = 0;
    while filled < head.len() {
        match f.read(head.get_mut(filled..).unwrap_or_default()) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(_) => return false,
        }
    }
    sniff(head.get(..filled).unwrap_or_default())
}

fn sniff(head: &[u8]) -> bool {
    let Some(block) = head.get(..tar::BLOCK) else {
        return false;
    };
    match tar::parse_header(block) {
        Ok(Some((name, size))) => {
            name == MARKER
                && size <= MAX_MANIFEST
                && head
                    .get(tar::BLOCK..)
                    .is_some_and(|m| m.starts_with(b"agepony-signed/"))
        }
        _ => false,
    }
}

/// Streaming counterpart of [`parse`]: writes the payload to `payload_out` as
/// it is read. `Ok(None)` if `input` is not a signed bundle at all (call
/// [`sniff_file`] first to avoid writing anything in that case); an error if
/// it is one but is damaged.
///
/// # Errors
///
/// A damaged bundle (missing entries, oversized manifest or signature, a
/// truncated archive), or I/O.
pub fn parse_stream(
    mut input: impl std::io::Read,
    payload_out: &mut dyn std::io::Write,
) -> Result<Option<StreamParsed>> {
    let damaged = |m: &str| CoreError::SignedFile(format!("signed bundle is damaged: {m}"));
    let mut manifest: Option<Vec<u8>> = None;
    let mut signature: Option<String> = None;
    let mut saw_payload = false;
    let mut digests = crate::signing::DigestWriter::new();
    let mut block = [0_u8; tar::BLOCK];
    let mut buf = zeroize::Zeroizing::new(vec![0_u8; crate::CHUNK]);

    loop {
        if read_full(&mut input, &mut block)? < tar::BLOCK {
            if manifest.is_none() {
                return Ok(None);
            }
            return Err(damaged("ends in the middle of a header"));
        }
        let Some((name, size)) = (match tar::parse_header(&block) {
            Ok(h) => h,
            Err(_) if manifest.is_none() => return Ok(None),
            Err(e) => return Err(damaged(&e.to_string())),
        }) else {
            break; // end-of-archive
        };
        let pad = tar::padding(size);
        if manifest.is_none() {
            if name != MARKER || size > MAX_MANIFEST {
                return Ok(None);
            }
            let m = read_entry(&mut input, size, pad)?;
            if !m.starts_with(b"agepony-signed/") {
                return Ok(None);
            }
            manifest = Some(m);
            continue;
        }
        match name.as_str() {
            PAYLOAD => {
                saw_payload = true;
                let mut left = size;
                while left > 0 {
                    let want = usize::try_from(left.min(buf.len() as u64)).unwrap_or(crate::CHUNK);
                    let slice = buf.get_mut(..want).unwrap_or_default();
                    let n = input.read(slice)?;
                    if n == 0 {
                        return Err(damaged("ends in the middle of the payload"));
                    }
                    let got = slice.get(..n).unwrap_or_default();
                    payload_out.write_all(got)?;
                    digests.update(got);
                    left -= n as u64;
                }
                skip(&mut input, pad as u64)?;
            }
            SIGNATURE => {
                if size > MAX_SIGNATURE {
                    return Err(damaged("signature entry is too large"));
                }
                let s = read_entry(&mut input, size, pad)?;
                signature = Some(String::from_utf8_lossy(&s).into_owned());
            }
            _ => skip(&mut input, size.saturating_add(pad as u64))?, // the format may grow
        }
    }

    let manifest = manifest.ok_or_else(|| damaged("no manifest"))?;
    let signature = signature.ok_or_else(|| damaged("no signature entry"))?;
    if !saw_payload {
        return Err(damaged("no payload entry"));
    }
    let (name, version) = describe(&manifest);
    Ok(Some(StreamParsed {
        name,
        signature_armored: signature,
        version,
        manifest,
        digests: digests.finish(),
    }))
}

fn read_full(input: &mut impl std::io::Read, buf: &mut [u8]) -> Result<usize> {
    let mut filled = 0;
    while filled < buf.len() {
        let n = input.read(buf.get_mut(filled..).unwrap_or_default())?;
        if n == 0 {
            break;
        }
        filled += n;
    }
    Ok(filled)
}

fn read_entry(input: &mut impl std::io::Read, size: u64, pad: usize) -> Result<Vec<u8>> {
    let len =
        usize::try_from(size).map_err(|_| CoreError::SignedFile("entry too large".to_owned()))?;
    let mut data = vec![0_u8; len];
    if read_full(input, &mut data)? < len {
        return Err(CoreError::SignedFile(
            "signed bundle is damaged: truncated entry".to_owned(),
        ));
    }
    skip(input, pad as u64)?;
    Ok(data)
}

fn skip<R: std::io::Read>(input: &mut R, n: u64) -> Result<()> {
    let copied = std::io::copy(
        &mut std::io::Read::take(&mut *input, n),
        &mut std::io::sink(),
    )?;
    if copied < n {
        return Err(CoreError::SignedFile(
            "signed bundle is damaged: truncated".to_owned(),
        ));
    }
    Ok(())
}

/// Name and version from a manifest.
fn describe(manifest: &[u8]) -> (String, u8) {
    // Lines end at LF, CRLF or a lone CR, as Kotlin's lineSequence reads them.
    let text = String::from_utf8_lossy(manifest)
        .replace("\r\n", "\n")
        .replace('\r', "\n");
    let version = if text.lines().next() == Some(VERSION_LINE_V2) {
        2
    } else {
        1
    };
    let name = text
        .lines()
        .find_map(|l| l.strip_prefix("name="))
        .map(str::trim)
        .filter(|n| !n.is_empty())
        .unwrap_or("file")
        .to_owned();
    (name, version)
}

/// Build the bundle tar from a payload and its armored SSHSIG.
///
/// # Errors
///
/// Whatever [`tar::create`] returns for an oversized entry or name.
pub fn build(original_name: &str, payload: &[u8], signature_armored: &str) -> Result<Vec<u8>> {
    let manifest = format!("{VERSION_LINE}\nname={}\n", sanitize_name(original_name));
    tar::create(&[
        Entry {
            name: MARKER.to_owned(),
            data: manifest.into_bytes(),
        },
        Entry {
            name: PAYLOAD.to_owned(),
            data: payload.to_vec(),
        },
        Entry {
            name: SIGNATURE.to_owned(),
            data: signature_armored.as_bytes().to_vec(),
        },
    ])
}

/// Parse `bytes` as a signed bundle, or return `None` if it is not one.
#[must_use]
pub fn parse(bytes: &[u8]) -> Option<Parsed> {
    use zeroize::Zeroize as _;
    // No size caps here, as in Android's parse: the bytes are already in
    // memory, and an oversized signature simply fails to verify rather than
    // making a signed message look unsigned.
    let mut entries = tar::extract(bytes).ok()?; // not a valid tar -> not a bundle
    let first = entries.first()?;
    if first.name != MARKER || !first.data.starts_with(b"agepony-signed/") {
        return None;
    }
    let manifest = first.data.clone();
    let signature_armored = entries
        .iter()
        .find(|e| e.name == SIGNATURE)
        .map(|e| String::from_utf8_lossy(&e.data).into_owned())?;
    let payload = entries
        .iter_mut()
        .find(|e| e.name == PAYLOAD)
        .map(|e| std::mem::take(&mut e.data))?;
    // The rest of the archive held plaintext too; wipe it before it is freed.
    for e in &mut entries {
        e.data.zeroize();
    }
    let (name, version) = describe(&manifest);
    Some(Parsed {
        name,
        payload,
        signature_armored,
        version,
        manifest,
    })
}

fn sanitize_name(name: &str) -> String {
    let cleaned = name.replace(['\n', '\r'], "_");
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        "file".to_owned()
    } else {
        trimmed.to_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn build_then_parse_round_trips() {
        let bundle = build(
            "report.pdf",
            b"the payload",
            "-----BEGIN SSH SIGNATURE-----\n…\n",
        )
        .unwrap();
        let parsed = parse(&bundle).expect("is a bundle");
        assert_eq!(parsed.name, "report.pdf");
        assert_eq!(parsed.payload, b"the payload");
        assert!(parsed.signature_armored.contains("BEGIN SSH SIGNATURE"));
    }

    #[test]
    fn the_marker_is_the_first_entry() {
        let bundle = build("x", b"y", "sig").unwrap();
        let entries = tar::extract(&bundle).unwrap();
        assert_eq!(entries[0].name, ".agepony-signed");
        assert_eq!(entries[1].name, "payload");
        assert_eq!(entries[2].name, "payload.sig");
    }

    #[test]
    fn a_plain_file_is_not_a_bundle() {
        assert!(parse(b"just some bytes, definitely not a tar").is_none());
    }

    #[test]
    fn an_ordinary_tar_is_not_a_bundle() {
        let tar = tar::create(&[Entry {
            name: "a.txt".to_owned(),
            data: b"hi".to_vec(),
        }])
        .unwrap();
        assert!(parse(&tar).is_none(), "first entry is not the marker");
    }

    #[test]
    fn a_name_with_newlines_is_sanitised() {
        let bundle = build("evil\nname", b"p", "s").unwrap();
        assert_eq!(parse(&bundle).unwrap().name, "evil_name");
    }

    /// The spec's test vector (docs/SIGNATURE_FORMATS_v2.md, section 2).
    #[test]
    fn v2_message_matches_the_spec_vector() {
        use sha2::Digest as _;
        let manifest = manifest_v2("report.pdf");
        assert_eq!(manifest, b"agepony-signed/2\nname=report.pdf\n");
        let m = v2_message(&manifest, &[0x22; 64]);
        assert_eq!(
            hex::encode(sha2::Sha256::digest(&m)),
            "f1e944ee38ee10dac9cbf6601f0dd110e826244d8dc01aa0662104433386d0b7"
        );
    }

    #[test]
    fn streamed_and_in_memory_v2_bundles_are_the_same_bytes() {
        let payload: Vec<u8> = (0..70_000_u32).map(|i| (i % 253) as u8).collect();
        let mem = build_v2("a.bin", &payload, "SIG").unwrap();
        let mut streamed = Vec::new();
        let digest = write_stream_v2(
            &mut streamed,
            &manifest_v2("a.bin"),
            &mut &payload[..],
            payload.len() as u64,
            "SIG",
        )
        .unwrap();
        assert_eq!(mem, streamed);
        use sha2::Digest as _;
        assert_eq!(digest.as_slice(), sha2::Sha512::digest(&payload).as_slice());
    }

    #[test]
    fn parse_stream_extracts_the_payload_and_reads_the_version() {
        let payload = b"streamed payload".to_vec();
        let bundle = build_v2("x.txt", &payload, "SIG").unwrap();
        assert!(sniff(&bundle));
        let mut out = Vec::new();
        let parsed = parse_stream(&bundle[..], &mut out).unwrap().unwrap();
        assert_eq!(out, payload);
        assert_eq!(parsed.version, 2);
        assert_eq!(parsed.name, "x.txt");
        assert_eq!(parsed.signature_armored, "SIG");

        let v1 = build("y", b"p", "S").unwrap();
        let mut out = Vec::new();
        assert_eq!(parse_stream(&v1[..], &mut out).unwrap().unwrap().version, 1);
    }

    #[test]
    fn parse_stream_says_none_for_non_bundles_and_errors_for_damaged_ones() {
        let mut out = Vec::new();
        assert!(
            parse_stream(&b"plain text, not a tar"[..], &mut out)
                .unwrap()
                .is_none()
        );
        let tar = tar::create(&[Entry {
            name: "a".to_owned(),
            data: b"b".to_vec(),
        }])
        .unwrap();
        assert!(parse_stream(&tar[..], &mut out).unwrap().is_none());
        assert!(!sniff(&tar));

        let bundle = build_v2("x", b"payload", "SIG").unwrap();
        let cut = &bundle[..tar::BLOCK * 3 + 3];
        assert!(parse_stream(cut, &mut Vec::new()).is_err());
    }

    #[test]
    fn an_oversized_signature_in_memory_is_still_a_bundle_and_fails_to_verify() {
        // Android's parse has no caps, so a 9 KiB signature entry is a bundle
        // whose signature fails, never a plain message showing raw tar.
        let big = "x".repeat(9 * 1024);
        let bundle = build_v2("t", b"payload", &big).unwrap();
        let parsed = parse(&bundle).expect("still a bundle");
        assert_eq!(parsed.payload, b"payload");
        assert!(!matches!(
            parsed.check(),
            crate::decrypt::SignatureCheck::Unsigned
        ));
    }

    #[test]
    fn a_lone_cr_ends_the_version_line_as_on_android() {
        let (name, version) = describe(b"agepony-signed/2\rname=x\r");
        assert_eq!((name.as_str(), version), ("x", 2));
    }

    #[test]
    fn a_blank_name_falls_back_to_file() {
        let bundle = build("   ", b"p", "s").unwrap();
        assert_eq!(parse(&bundle).unwrap().name, "file");
    }
}
