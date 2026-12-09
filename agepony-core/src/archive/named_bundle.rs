//! AgePony's "named bundle": how a passphrase file hides its name.
//!
//! age requires an scrypt stanza to stand alone, so a passphrase file cannot
//! carry the name stanza ([`crate::naming`]). The name goes inside the
//! encryption instead, in a small USTAR archive, and the outer file gets a
//! random name.
//!
//! Entry order:
//!
//! ```text
//! .agepony-name   manifest, exactly "agepony-name/1\nname=<name>\n"
//! <name>          the file itself, under its name cut to the 100-byte field
//! ```
//!
//! The manifest is the name AgePony restores. The payload entry's name is only
//! there so `age -d f.age | tar -x` writes the file under its name too.
//!
//! Signed passphrase files do not use this: the signed bundle already keeps
//! the name. Byte for byte the same as Android's `archive/NamedBundle.kt` and
//! iOS's `Archive/NamedBundle.swift`.

use super::tar;
use crate::error::{CoreError, Result};
use crate::naming;

/// The first entry's name, which identifies the bundle.
pub const MARKER: &str = ".agepony-name";
const VERSION_LINE: &str = "agepony-name/1";
const MANIFEST_PREFIX: &str = "agepony-name/";
/// Largest manifest accepted.
pub const MAX_MANIFEST: u64 = 1024;
const TAR_NAME_BYTES: usize = 100;

fn damaged(why: &str) -> CoreError {
    CoreError::HiddenName(format!("the hidden name wrapper is damaged: {why}"))
}

/// The manifest for `original_name` (normalized first).
#[must_use]
pub fn manifest(original_name: &str) -> Vec<u8> {
    format!(
        "{VERSION_LINE}\nname={}\n",
        naming::normalize(original_name)
    )
    .into_bytes()
}

/// The payload entry's name inside the tar: the normalized name, cut to fit.
#[must_use]
pub fn payload_entry_name(original_name: &str) -> String {
    naming::fit(&naming::normalize(original_name), TAR_NAME_BYTES)
}

/// The whole bundle in memory. For text and small inputs.
///
/// # Errors
///
/// If the payload is too large for a USTAR entry.
pub fn build(original_name: &str, payload: &[u8]) -> Result<Vec<u8>> {
    tar::create(&[
        tar::Entry {
            name: MARKER.to_owned(),
            data: manifest(original_name),
        },
        tar::Entry {
            name: payload_entry_name(original_name),
            data: payload.to_vec(),
        },
    ])
}

/// Bytes [`write_stream`] writes for a payload of `payload_size` bytes.
#[must_use]
pub fn size_of(original_name: &str, payload_size: u64) -> u64 {
    let m = manifest(original_name).len() as u64;
    let block = tar::BLOCK as u64;
    block
        + m
        + tar::padding(m) as u64
        + block
        + payload_size
        + tar::padding(payload_size) as u64
        + 2 * block
}

/// Write the bundle to `out`, reading exactly `payload_size` bytes of payload
/// from `payload`. The streaming counterpart of [`build`], byte for byte.
///
/// # Errors
///
/// I/O, a payload too large for a USTAR entry, or a payload that turns out
/// shorter or longer than `payload_size` (the file changed underneath).
pub fn write_stream(
    out: &mut dyn std::io::Write,
    original_name: &str,
    payload: &mut dyn std::io::Read,
    payload_size: u64,
) -> Result<()> {
    let zeros = [0_u8; tar::BLOCK];
    let m = manifest(original_name);
    out.write_all(&tar::header(MARKER, m.len() as u64, 0)?)?;
    out.write_all(&m)?;
    out.write_all(
        zeros
            .get(..tar::padding(m.len() as u64))
            .unwrap_or_default(),
    )?;

    out.write_all(&tar::header(
        &payload_entry_name(original_name),
        payload_size,
        0,
    )?)?;
    let mut buf = zeroize::Zeroizing::new(vec![0_u8; crate::CHUNK]);
    let mut done = 0_u64;
    loop {
        let n = payload.read(&mut buf)?;
        if n == 0 {
            break;
        }
        done = done.saturating_add(n as u64);
        if done > payload_size {
            return Err(CoreError::HiddenName(
                "the file changed while it was being encrypted; try again".to_owned(),
            ));
        }
        out.write_all(buf.get(..n).unwrap_or_default())?;
    }
    if done != payload_size {
        return Err(CoreError::HiddenName(
            "the file changed while it was being encrypted; try again".to_owned(),
        ));
    }
    out.write_all(zeros.get(..tar::padding(payload_size)).unwrap_or_default())?;
    out.write_all(&zeros)?;
    out.write_all(&zeros)?;
    Ok(())
}

/// The name a manifest records.
fn name_from_manifest(data: &[u8]) -> Result<String> {
    let text = std::str::from_utf8(data).map_err(|_| damaged("the manifest is not valid UTF-8"))?;
    let mut lines: Vec<&str> = text.split('\n').collect();
    if lines.last() == Some(&"") {
        lines.pop();
    }
    let first = lines
        .first()
        .filter(|l| l.starts_with(MANIFEST_PREFIX))
        .ok_or_else(|| damaged("the manifest has no version line"))?;
    if *first != VERSION_LINE {
        return Err(CoreError::HiddenName(format!(
            "this file's hidden name was written by a newer AgePony ('{first}')"
        )));
    }
    lines
        .iter()
        .skip(1)
        .find_map(|l| l.strip_prefix("name="))
        .map(str::to_owned)
        .ok_or_else(|| damaged("the manifest has no name"))
}

/// A parsed bundle. `name` is as sealed: pass it through
/// [`naming::safe_file_name`] before using it on disk.
#[derive(Debug, PartialEq, Eq)]
pub struct Parsed {
    /// The manifest name.
    pub name: String,
    /// The file itself.
    pub payload: Vec<u8>,
}

/// The bundle read whole, or `Ok(None)` if `bytes` is not a named bundle at
/// all.
///
/// # Errors
///
/// [`CoreError::HiddenName`] if the marker is there but the rest is wrong.
pub fn parse(bytes: &[u8]) -> Result<Option<Parsed>> {
    let Ok(mut entries) = tar::extract(bytes) else {
        return Ok(None);
    };
    let Some(first) = entries.first() else {
        return Ok(None);
    };
    if first.name != MARKER {
        return Ok(None);
    }
    if first.data.len() as u64 > MAX_MANIFEST {
        return Err(damaged("the manifest is too large"));
    }
    let name = name_from_manifest(&first.data)?;
    match entries.len() {
        1 => Err(damaged("it holds no file")),
        2 => {
            let payload = entries.pop().map(|e| e.data).unwrap_or_default();
            Ok(Some(Parsed { name, payload }))
        }
        _ => Err(damaged("it holds more than one file")),
    }
}

/// Whether the file at `path` starts like a named bundle: a valid tar header
/// whose entry is the marker with a plausible manifest size.
#[must_use]
pub fn sniff_file(path: &std::path::Path) -> bool {
    let Ok(mut f) = std::fs::File::open(path) else {
        return false;
    };
    let mut block = [0_u8; tar::BLOCK];
    match read_full(&mut f, &mut block) {
        Ok(n) if n == tar::BLOCK => {}
        _ => return false,
    }
    matches!(
        tar::parse_header(&block),
        Ok(Some((name, size))) if name == MARKER && size <= MAX_MANIFEST
    )
}

/// Streaming counterpart of [`parse`]: writes the payload to `payload_out` as
/// it is read and returns the manifest name. `Ok(None)` if `input` is not a
/// named bundle (call [`sniff_file`] first so nothing is written then).
///
/// # Errors
///
/// A damaged bundle, or I/O.
pub fn parse_stream(
    mut input: impl std::io::Read,
    payload_out: &mut dyn std::io::Write,
) -> Result<Option<String>> {
    let mut block = [0_u8; tar::BLOCK];
    if read_full(&mut input, &mut block)? < tar::BLOCK {
        return Ok(None);
    }
    let (m_name, m_size) = match tar::parse_header(&block) {
        Ok(Some(h)) => h,
        _ => return Ok(None),
    };
    if m_name != MARKER || m_size > MAX_MANIFEST {
        return Ok(None);
    }
    let mut manifest = vec![0_u8; usize::try_from(m_size).unwrap_or(0)];
    if read_full(&mut input, &mut manifest)? < manifest.len() {
        return Err(damaged("it ends in the middle of the manifest"));
    }
    skip(&mut input, tar::padding(m_size) as u64)?;
    let name = name_from_manifest(&manifest)?;

    if read_full(&mut input, &mut block)? < tar::BLOCK {
        return Err(damaged("it holds no file"));
    }
    let (_, size) = tar::parse_header(&block)
        .map_err(|e| damaged(&e.to_string()))?
        .ok_or_else(|| damaged("it holds no file"))?;
    let mut buf = zeroize::Zeroizing::new(vec![0_u8; crate::CHUNK]);
    let mut left = size;
    while left > 0 {
        let want = usize::try_from(left).unwrap_or(usize::MAX).min(buf.len());
        let n = input.read(buf.get_mut(..want).unwrap_or_default())?;
        if n == 0 {
            return Err(damaged("it ends in the middle of the file"));
        }
        payload_out.write_all(buf.get(..n).unwrap_or_default())?;
        left -= n as u64;
    }
    skip(&mut input, tar::padding(size) as u64)?;

    // Only the end-of-archive marker may follow.
    let n = read_full(&mut input, &mut block)?;
    if n == tar::BLOCK {
        if let Some((_, _)) = tar::parse_header(&block).map_err(|e| damaged(&e.to_string()))? {
            return Err(damaged("it holds more than one file"));
        }
    } else if n != 0 {
        return Err(damaged("it ends in the middle of a header"));
    }
    Ok(Some(name))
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

fn skip<R: std::io::Read>(input: &mut R, n: u64) -> Result<()> {
    let copied = std::io::copy(
        &mut std::io::Read::take(&mut *input, n),
        &mut std::io::sink(),
    )?;
    if copied < n {
        return Err(damaged("it is cut short"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest as _, Sha256};

    fn pattern(n: usize) -> Vec<u8> {
        (0..n).map(|i| (i * 31 + 7) as u8).collect()
    }

    #[test]
    fn the_layout_is_the_manifest_then_the_file() {
        let bundle = build("notes.txt", b"hi").unwrap();
        let entries = tar::extract(&bundle).unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].name, ".agepony-name");
        assert_eq!(entries[0].data, b"agepony-name/1\nname=notes.txt\n");
        assert_eq!(entries[1].name, "notes.txt");
        assert_eq!(entries[1].data, b"hi");
    }

    /// SHA-256 of the whole bundle, the same vector the Android and iOS
    /// suites hold their writers to.
    #[test]
    fn the_bytes_match_the_phones() {
        let bundle = build("notes.txt", b"hi").unwrap();
        assert_eq!(bundle.len(), 3072);
        assert_eq!(
            hex::encode(Sha256::digest(&bundle)),
            "f2c0e81e9c83437e5f0a6126434c6455e14a14727c2f52decfc423f036029e67"
        );
    }

    #[test]
    fn streaming_writes_the_same_bytes_as_build() {
        for n in [0, 1, 511, 512, 513, 70_000] {
            let payload = pattern(n);
            let mut out = Vec::new();
            write_stream(&mut out, "a b.bin", &mut payload.as_slice(), n as u64).unwrap();
            assert_eq!(out, build("a b.bin", &payload).unwrap(), "size {n}");
            assert_eq!(out.len() as u64, size_of("a b.bin", n as u64));
        }
    }

    #[test]
    fn a_payload_that_changes_size_is_refused() {
        let payload = pattern(100);
        let mut out = Vec::new();
        assert!(write_stream(&mut out, "f", &mut payload.as_slice(), 99).is_err());
        let mut out = Vec::new();
        assert!(write_stream(&mut out, "f", &mut payload.as_slice(), 101).is_err());
    }

    #[test]
    fn parse_round_trips_in_memory_and_as_a_stream() {
        for n in [0, 2, 512, 10_000] {
            let payload = pattern(n);
            let bundle = build("dir/photo.jpg", &payload).unwrap();
            let parsed = parse(&bundle).unwrap().unwrap();
            assert_eq!(parsed.name, "photo.jpg");
            assert_eq!(parsed.payload, payload);

            let mut out = Vec::new();
            let name = parse_stream(bundle.as_slice(), &mut out).unwrap();
            assert_eq!(name.as_deref(), Some("photo.jpg"));
            assert_eq!(out, payload);
        }
    }

    #[test]
    fn a_long_name_is_whole_in_the_manifest_and_cut_in_the_tar() {
        let long = "n".repeat(180) + ".txt";
        let bundle = build(&long, b"x").unwrap();
        let entries = tar::extract(&bundle).unwrap();
        assert_eq!(entries[1].name.len(), 100);
        assert!(entries[1].name.ends_with(".txt"));
        assert_eq!(parse(&bundle).unwrap().unwrap().name, long);
    }

    #[test]
    fn other_data_is_not_a_bundle() {
        // Plain bytes, another tar, and a file that opens with a zero block
        // (a disk image) all pass through untouched.
        assert!(parse(b"just some text").unwrap().is_none());
        let other = tar::create(&[tar::Entry {
            name: "a.txt".to_owned(),
            data: b"a".to_vec(),
        }])
        .unwrap();
        assert!(parse(&other).unwrap().is_none());
        let zeros = vec![0_u8; 4096];
        assert!(parse(&zeros).unwrap().is_none());

        let mut out = Vec::new();
        assert!(parse_stream(other.as_slice(), &mut out).unwrap().is_none());
        assert!(parse_stream(zeros.as_slice(), &mut out).unwrap().is_none());
        assert!(parse_stream(&b"short"[..], &mut out).unwrap().is_none());
        assert!(out.is_empty());
    }

    #[test]
    fn a_damaged_bundle_is_an_error_not_a_plain_file() {
        let bundle = build("notes.txt", &pattern(2000)).unwrap();

        // Cut inside the payload.
        let cut = &bundle[..1500];
        let mut out = Vec::new();
        assert!(parse_stream(cut, &mut out).is_err());

        // A second payload entry.
        let three = tar::create(&[
            tar::Entry {
                name: MARKER.to_owned(),
                data: manifest("a"),
            },
            tar::Entry {
                name: "a".to_owned(),
                data: b"1".to_vec(),
            },
            tar::Entry {
                name: "b".to_owned(),
                data: b"2".to_vec(),
            },
        ])
        .unwrap();
        assert!(parse(&three).is_err());
        let mut out = Vec::new();
        assert!(parse_stream(three.as_slice(), &mut out).is_err());

        // The marker with no payload, and a manifest from the future.
        let only = tar::create(&[tar::Entry {
            name: MARKER.to_owned(),
            data: manifest("a"),
        }])
        .unwrap();
        assert!(parse(&only).is_err());
        let future = tar::create(&[
            tar::Entry {
                name: MARKER.to_owned(),
                data: b"agepony-name/2\nname=a\n".to_vec(),
            },
            tar::Entry {
                name: "a".to_owned(),
                data: b"1".to_vec(),
            },
        ])
        .unwrap();
        assert!(parse(&future).is_err());
    }
}
