//! "Hide file name" (AgePony 5.2.0 on the phones, Desktop 3.0.0).
//!
//! age has nowhere to keep a file name, so the name used to travel in the
//! outer name (`photo.jpg.age`), where anyone can read it. With Hide file name
//! the outer name is random, or one the user types, and the real one rides
//! inside the encryption:
//!
//! - public-key recipients: an `agepony.com/name v1` header stanza
//!   ([`seal`] / [`open_header`]), encrypted under a key derived from the file
//!   key. Plain `age` ignores the stanza and returns the bare payload.
//! - passphrase files: age requires an scrypt stanza to stand alone, so the
//!   name goes in a small tar wrapper, [`crate::archive::named_bundle`].
//!
//! Stanza body: `12-byte nonce || ChaCha20-Poly1305(key, nonce, P)`, no
//! associated data, with
//! `key = HKDF-SHA256(ikm = file key, salt = "", info = "agepony.com/name-v1")`
//! and `P = uint16 BE n || n bytes of UTF-8 || zero padding to 256 bytes`, so
//! the header says nothing about the name's length.
//!
//! Byte-for-byte the same as Android's `naming/` package and iOS's `Naming/`;
//! the test vector below is theirs.

use crate::error::{CoreError, Result};
use age_core::format::Stanza;
use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use hkdf::Hkdf;
use sha2::Sha256;
use unicode_segmentation::UnicodeSegmentation as _;
use zeroize::Zeroizing;

/// The stanza type.
pub const TYPE: &str = "agepony.com/name";
const VERSION_V1: &str = "v1";
const KEY_INFO_V1: &[u8] = b"agepony.com/name-v1";
const NONCE_LEN: usize = 12;
const TAG_LEN: usize = 16;
const PADDED_LEN: usize = 256;
/// Exact body length of a v1 stanza.
pub const BODY_LENGTH: usize = NONCE_LEN + PADDED_LEN + TAG_LEN;

/// Longest name, in UTF-8 bytes, either carrier will hold.
pub const MAX_NAME_BYTES: usize = 254;
/// Hex characters in a random outer name (48 bits).
pub const OUTER_NAME_HEX_LENGTH: usize = 12;
/// Longest stem, in UTF-8 bytes, a typed outer name keeps before any batch
/// number and `.age` are added.
pub const MAX_CUSTOM_STEM_BYTES: usize = 190;
/// Most characters a restored name keeps on disk.
const SAFE_NAME_MAX_CHARACTERS: usize = 200;

const AGE_SUFFIX: &str = ".age";

// ------------------------------------------------------------ name rules ---

/// Unicode space separators (category Zs) and tab: what Swift's `.whitespaces`
/// trims, which is the set both phones use.
fn is_space(c: char) -> bool {
    matches!(
        c,
        '\t' | ' ' | '\u{00A0}' | '\u{1680}' | '\u{2000}'
            ..='\u{200A}' | '\u{202F}' | '\u{205F}' | '\u{3000}'
    )
}

/// [`is_space`] plus the newline characters (Swift's `.whitespacesAndNewlines`).
fn is_space_or_newline(c: char) -> bool {
    is_space(c) || matches!(c, '\n'..='\r' | '\u{0085}' | '\u{2028}' | '\u{2029}')
}

/// Last path component, NUL removed, CR and LF replaced with `_`, trimmed.
fn clean(name: &str) -> String {
    let last = name.split('/').rfind(|s| !s.is_empty()).unwrap_or("");
    let replaced: String = last
        .chars()
        .filter(|&c| c != '\0')
        .map(|c| if c == '\r' || c == '\n' { '_' } else { c })
        .collect();
    replaced.trim_matches(is_space).to_owned()
}

/// The longest run of whole characters from `chars` that fits in `max_bytes`.
fn prefix(chars: &[&str], max_bytes: usize) -> String {
    let mut out = String::new();
    for ch in chars {
        if out.len() + ch.len() > max_bytes {
            break;
        }
        out.push_str(ch);
    }
    out
}

/// `name` shortened to at most `max_bytes` UTF-8 bytes. The part before the
/// last dot is cut, between whole characters, so the extension survives; if
/// the extension alone leaves no room, the whole name is cut instead.
#[must_use]
pub fn fit(name: &str, max_bytes: usize) -> String {
    if name.len() <= max_bytes {
        return name.to_owned();
    }
    let chars: Vec<&str> = name.graphemes(true).collect();
    if let Some(dot) = chars.iter().rposition(|c| *c == ".").filter(|&d| d > 0) {
        let (base_chars, ext_chars) = chars.split_at(dot);
        let ext: String = ext_chars.concat();
        if let Some(room) = max_bytes.checked_sub(ext.len()).filter(|&r| r >= 1) {
            let base = prefix(base_chars, room);
            if !base.is_empty() {
                return base + &ext;
            }
        }
    }
    let cut = prefix(&chars, max_bytes);
    if cut.is_empty() {
        "file".to_owned()
    } else {
        cut
    }
}

/// The name as it will be sealed: last path component, NUL removed, CR and LF
/// replaced with `_`, trimmed, `file` if nothing is left, then fitted to
/// [`MAX_NAME_BYTES`].
#[must_use]
pub fn normalize(name: &str) -> String {
    let cleaned = clean(name);
    fit(
        if cleaned.is_empty() { "file" } else { &cleaned },
        MAX_NAME_BYTES,
    )
}

/// A fresh outer name: 12 random hex characters plus `.age`.
///
/// # Errors
///
/// If the OS random source fails.
pub fn random_outer_name() -> Result<String> {
    let mut bytes = [0_u8; OUTER_NAME_HEX_LENGTH / 2];
    getrandom::fill(&mut bytes).map_err(|e| CoreError::BareIo(std::io::Error::other(e)))?;
    let mut out = String::with_capacity(OUTER_NAME_HEX_LENGTH + AGE_SUFFIX.len());
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out.push_str(AGE_SUFFIX);
    Ok(out)
}

/// The outer name for an encrypted file whose real name is hidden.
///
/// `custom` is what the user typed: cleaned like a real name, a trailing
/// `.age` dropped (it is added back), shortened to [`MAX_CUSTOM_STEM_BYTES`].
/// Blank means a random name. `index` numbers a batch: "box" becomes
/// "box-1.age", "box-2.age".
///
/// # Errors
///
/// If a random name is needed and the OS random source fails.
pub fn outer_name(custom: Option<&str>, index: Option<usize>) -> Result<String> {
    let mut stem = clean(custom.unwrap_or(""));
    if stem.to_lowercase().ends_with(AGE_SUFFIX) {
        let cut = stem.len() - AGE_SUFFIX.len();
        stem = stem
            .get(..cut)
            .unwrap_or("")
            .trim_matches(is_space)
            .to_owned();
    }
    if stem.is_empty() {
        return random_outer_name();
    }
    let mut stem = fit(&stem, MAX_CUSTOM_STEM_BYTES);
    if let Some(i) = index {
        stem.push_str(&format!("-{i}"));
    }
    Ok(stem + AGE_SUFFIX)
}

/// A name from inside a file made safe to use on disk: last path component
/// only, NUL removed, trimmed, never empty, `.` or `..`, at most 200
/// characters. On Windows the characters the file system refuses are replaced
/// too, so a name made on a phone still saves.
#[must_use]
pub fn safe_file_name(name: &str, fallback: &str) -> String {
    let last = name
        .split(['/', '\\'])
        .rfind(|s| !s.is_empty())
        .unwrap_or("");
    let no_nul: String = last.chars().filter(|&c| c != '\0').collect();
    let cleaned = no_nul.trim_matches(is_space_or_newline);
    if cleaned.is_empty() || cleaned == "." || cleaned == ".." {
        return fallback.to_owned();
    }
    let capped: String = cleaned
        .graphemes(true)
        .take(SAFE_NAME_MAX_CHARACTERS)
        .collect();
    platform_safe(capped, fallback)
}

#[cfg(windows)]
fn platform_safe(name: String, fallback: &str) -> String {
    let replaced: String = name
        .chars()
        .map(|c| match c {
            '<' | '>' | ':' | '"' | '|' | '?' | '*' => '_',
            c if c.is_control() => '_',
            c => c,
        })
        .collect();
    let trimmed = replaced.trim_end_matches(['.', ' ']);
    if trimmed.is_empty() {
        fallback.to_owned()
    } else {
        trimmed.to_owned()
    }
}

#[cfg(not(windows))]
fn platform_safe(name: String, _fallback: &str) -> String {
    name
}

// ---------------------------------------------------------------- stanza ---

fn key(file_key: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
    let hk = Hkdf::<Sha256>::new(Some(&[]), file_key);
    let mut out = Zeroizing::new([0_u8; 32]);
    hk.expand(KEY_INFO_V1, &mut out[..])
        .map_err(|_| CoreError::BareIo(std::io::Error::other("HKDF length")))?;
    Ok(out)
}

fn padded(name: &str) -> Result<[u8; PADDED_LEN]> {
    let bytes = name.as_bytes();
    let len = u16::try_from(bytes.len())
        .ok()
        .filter(|&n| usize::from(n) <= MAX_NAME_BYTES)
        .ok_or_else(|| CoreError::BareIo(std::io::Error::other("name was not normalized")))?;
    let mut p = [0_u8; PADDED_LEN];
    if let Some(head) = p.get_mut(..2) {
        head.copy_from_slice(&len.to_be_bytes());
    }
    if let Some(slot) = p.get_mut(2..2 + bytes.len()) {
        slot.copy_from_slice(bytes);
    }
    Ok(p)
}

/// A v1 stanza sealing `name` (normalized first) under `file_key`.
///
/// # Errors
///
/// If the OS random source fails.
pub fn seal(file_key: &[u8], name: &str) -> Result<Stanza> {
    let mut nonce = [0_u8; NONCE_LEN];
    getrandom::fill(&mut nonce).map_err(|e| CoreError::BareIo(std::io::Error::other(e)))?;
    seal_with(file_key, name, &nonce)
}

fn seal_with(file_key: &[u8], name: &str, nonce: &[u8; NONCE_LEN]) -> Result<Stanza> {
    let k = key(file_key)?;
    let cipher = ChaCha20Poly1305::new(&Key::from(*k));
    let p = Zeroizing::new(padded(&normalize(name))?);
    let sealed = cipher
        .encrypt(&Nonce::from(*nonce), &p[..])
        .map_err(|_| CoreError::BareIo(std::io::Error::other("name stanza seal failed")))?;
    let mut body = nonce.to_vec();
    body.extend_from_slice(&sealed);
    Ok(Stanza {
        tag: TYPE.to_owned(),
        args: vec![VERSION_V1.to_owned()],
        body,
    })
}

/// What a header's name stanza holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Opening {
    /// No name stanza: the outer name is the only name.
    Absent,
    /// A name stanza is there but cannot be read. The decrypt still succeeds;
    /// the outer name is used and the UI says the real one could not be read.
    Unreadable(String),
    /// The stanza opened. The name is as sealed: pass it through
    /// [`safe_file_name`] before using it on disk.
    Opened(String),
}

/// Three-way read of a header's name stanza. The header MAC must already have
/// been checked under `file_key`.
#[must_use]
pub fn open_header(file_key: &[u8], stanzas: &[Stanza]) -> Opening {
    let mut found = stanzas.iter().filter(|s| s.tag == TYPE);
    let Some(first) = found.next() else {
        return Opening::Absent;
    };
    if found.next().is_some() {
        return Opening::Unreadable("the header has more than one name stanza".to_owned());
    }
    open_one(file_key, first)
}

fn open_one(file_key: &[u8], stanza: &Stanza) -> Opening {
    let unreadable = |why: &str| Opening::Unreadable(why.to_owned());
    let [version] = stanza.args.as_slice() else {
        return unreadable("name stanza has unexpected arguments");
    };
    if version != VERSION_V1 {
        return Opening::Unreadable(format!("unsupported name stanza version '{version}'"));
    }
    if stanza.body.len() != BODY_LENGTH {
        return unreadable("name stanza body is the wrong length");
    }
    let (nonce, sealed) = stanza.body.split_at(NONCE_LEN);
    let Ok(nonce) = <[u8; NONCE_LEN]>::try_from(nonce) else {
        return unreadable("name stanza body is the wrong length");
    };
    let Ok(k) = key(file_key) else {
        return unreadable("name stanza key could not be derived");
    };
    let cipher = ChaCha20Poly1305::new(&Key::from(*k));
    let Ok(p) = cipher.decrypt(&Nonce::from(nonce), sealed) else {
        return unreadable("name stanza does not open under this file's key");
    };
    let p = Zeroizing::new(p);
    if p.len() != PADDED_LEN {
        return unreadable("name stanza holds the wrong length");
    }
    let n = match (p.first(), p.get(1)) {
        (Some(&hi), Some(&lo)) => usize::from(u16::from_be_bytes([hi, lo])),
        _ => return unreadable("name stanza holds the wrong length"),
    };
    if n > MAX_NAME_BYTES {
        return unreadable("name stanza length is out of range");
    }
    let (name_bytes, padding) = p.get(2..).unwrap_or_default().split_at(n);
    if padding.iter().any(|&b| b != 0) {
        return unreadable("name stanza padding is not zero");
    }
    if name_bytes.contains(&0) {
        return unreadable("name stanza is not valid UTF-8");
    }
    match std::str::from_utf8(name_bytes) {
        Ok(name) => Opening::Opened(name.to_owned()),
        Err(_) => unreadable("name stanza is not valid UTF-8"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const VECTOR_FILE_KEY: [u8; 16] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];
    const VECTOR_NONCE: [u8; 12] = [
        0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xab,
    ];
    /// HKDF-SHA256(file key 00..0f, salt empty, info "agepony.com/name-v1", 32).
    const VECTOR_KEY: &str = "7b6230c9721c0d38ddf278cffc3e74f018a6758cfb60e05f4f98797876d24cc4";
    /// The iOS and Android test vector body, verbatim.
    const VECTOR_BODY: &str = concat!(
        "a0a1a2a3a4a5a6a7a8a9aaabd0a74ba356302b3b6774ef6621760e4b16603c2f56f18bb1958361b8f60f9958",
        "4c510349ec0a9ce6b86316595c04bd671a2e63a326b973b09abd18ca1d8b3b78034d2cc5051d67b50cf5b7db",
        "48b58d9b97a2d59997942b6a2e9c7112f1075050be051f0ddc7c7c989f0c675e07d3f57811664ce3d635b3d7",
        "3a3e509ad840f5c3bdac40375ad1ae3e4bc09f380ab8fc4b47ab2f84307b6fe244ad5ad0f6ab57d14192da44",
        "c206fbbd1f2ffa6483a138d09a8fa99eede77e0172031ed8f90cda54b3a20f2437a1fc6891db675b2a221133",
        "89944c60159acbc66ed2af7922c5f2bd5c16dd58a5bb43b46b03ffeeba340ec1ed4377b42c3a354e958d5a2c",
        "b2b58ed4db345e1e1123b27daa586f5e4ab85589",
    );

    #[test]
    fn the_key_derivation_matches_the_phones() {
        assert_eq!(hex::encode(&key(&VECTOR_FILE_KEY).unwrap()[..]), VECTOR_KEY);
    }

    #[test]
    fn the_stanza_body_matches_the_phones() {
        let s = seal_with(&VECTOR_FILE_KEY, "tax-return-2025.pdf", &VECTOR_NONCE).unwrap();
        assert_eq!(s.tag, "agepony.com/name");
        assert_eq!(s.args, vec!["v1".to_owned()]);
        assert_eq!(s.body.len(), BODY_LENGTH);
        assert_eq!(hex::encode(&s.body), VECTOR_BODY);
    }

    #[test]
    fn the_phones_vector_opens() {
        let s = Stanza {
            tag: TYPE.to_owned(),
            args: vec!["v1".to_owned()],
            body: hex::decode(VECTOR_BODY).unwrap(),
        };
        assert_eq!(
            open_header(&VECTOR_FILE_KEY, &[s]),
            Opening::Opened("tax-return-2025.pdf".to_owned())
        );
    }

    #[test]
    fn every_name_seals_to_the_same_length() {
        let short = seal(&VECTOR_FILE_KEY, "a").unwrap();
        let long = seal(&VECTOR_FILE_KEY, &("b".repeat(200) + ".txt")).unwrap();
        assert_eq!(short.body.len(), long.body.len());
        assert_ne!(short.body, long.body);
    }

    fn seal_raw(p: &[u8], file_key: &[u8]) -> Stanza {
        let k = key(file_key).unwrap();
        let cipher = ChaCha20Poly1305::new(&Key::from(*k));
        let mut body = VECTOR_NONCE.to_vec();
        body.extend_from_slice(&cipher.encrypt(&Nonce::from(VECTOR_NONCE), p).unwrap());
        Stanza {
            tag: TYPE.to_owned(),
            args: vec!["v1".to_owned()],
            body,
        }
    }

    fn copy(s: &Stanza) -> Stanza {
        Stanza {
            tag: s.tag.clone(),
            args: s.args.clone(),
            body: s.body.clone(),
        }
    }

    fn unreadable(stanzas: &[Stanza]) -> bool {
        matches!(
            open_header(&VECTOR_FILE_KEY, stanzas),
            Opening::Unreadable(_)
        )
    }

    #[test]
    fn a_header_without_the_stanza_is_absent() {
        let other = Stanza {
            tag: "X25519".to_owned(),
            args: vec![],
            body: vec![],
        };
        assert_eq!(open_header(&VECTOR_FILE_KEY, &[other]), Opening::Absent);
        assert_eq!(open_header(&VECTOR_FILE_KEY, &[]), Opening::Absent);
    }

    #[test]
    fn damaged_stanzas_are_unreadable_never_absent() {
        let good = seal(&VECTOR_FILE_KEY, "a").unwrap();

        // Two of them.
        let again = seal(&VECTOR_FILE_KEY, "b").unwrap();
        assert!(unreadable(&[copy(&good), again]));

        // Another file's key.
        assert!(matches!(
            open_header(&[7; 16], std::slice::from_ref(&good)),
            Opening::Unreadable(_)
        ));

        // Wrong version, wrong argument count, wrong length, a flipped byte.
        let mut v2 = copy(&good);
        v2.args = vec!["v2".to_owned()];
        assert!(unreadable(&[v2]));
        let mut extra = copy(&good);
        extra.args.push("x".to_owned());
        assert!(unreadable(&[extra]));
        let mut short = copy(&good);
        short.body.pop();
        assert!(unreadable(&[short]));
        let mut flipped = good;
        flipped.body[20] ^= 1;
        assert!(unreadable(&[flipped]));

        // Authentic but malformed plaintexts.
        let mut too_long = [0_u8; PADDED_LEN];
        too_long[..2].copy_from_slice(&255_u16.to_be_bytes());
        assert!(unreadable(&[seal_raw(&too_long, &VECTOR_FILE_KEY)]));
        let mut dirty_padding = [0_u8; PADDED_LEN];
        dirty_padding[..2].copy_from_slice(&1_u16.to_be_bytes());
        dirty_padding[2] = b'a';
        dirty_padding[200] = 1;
        assert!(unreadable(&[seal_raw(&dirty_padding, &VECTOR_FILE_KEY)]));
        let mut nul_inside = [0_u8; PADDED_LEN];
        nul_inside[..2].copy_from_slice(&3_u16.to_be_bytes());
        nul_inside[2] = b'a';
        nul_inside[4] = b'b';
        assert!(unreadable(&[seal_raw(&nul_inside, &VECTOR_FILE_KEY)]));
        let mut bad_utf8 = [0_u8; PADDED_LEN];
        bad_utf8[..2].copy_from_slice(&2_u16.to_be_bytes());
        bad_utf8[2] = 0xff;
        bad_utf8[3] = 0xfe;
        assert!(unreadable(&[seal_raw(&bad_utf8, &VECTOR_FILE_KEY)]));
        assert!(unreadable(&[seal_raw(&[0_u8; 100], &VECTOR_FILE_KEY)]));
    }

    #[test]
    fn normalize_cleans_a_name_the_way_the_phones_do() {
        assert_eq!(normalize("dir/sub/report.pdf"), "report.pdf");
        assert_eq!(normalize("  a\nb\r.txt "), "a_b_.txt");
        assert_eq!(normalize("nul\0.txt"), "nul.txt");
        assert_eq!(normalize("   "), "file");
        assert_eq!(normalize("/"), "file");
    }

    #[test]
    fn a_long_name_keeps_its_extension() {
        let long = "é".repeat(200) + ".jpeg";
        let fitted = normalize(&long);
        assert!(fitted.len() <= MAX_NAME_BYTES);
        assert!(fitted.ends_with(".jpeg"));
        assert!(fitted.starts_with('é'));

        let fitted = normalize(&("a.".to_owned() + &"x".repeat(300)));
        assert_eq!(fitted.len(), MAX_NAME_BYTES);
        assert!(fitted.starts_with("a.x"));
    }

    #[test]
    fn cuts_land_between_whole_characters() {
        // e + combining acute: three bytes, one character.
        let e = "e\u{301}";
        assert_eq!(
            fit(&(e.repeat(100) + ".txt"), MAX_NAME_BYTES),
            e.repeat(83) + ".txt"
        );
        assert_eq!(fit(&"😀".repeat(70), 10), "😀".repeat(2));
    }

    #[test]
    fn a_typed_outer_name_is_cleaned_and_numbered() {
        assert_eq!(outer_name(Some("box"), None).unwrap(), "box.age");
        assert_eq!(outer_name(Some(" box.AGE "), None).unwrap(), "box.age");
        assert_eq!(outer_name(Some("a/b\nc"), None).unwrap(), "b_c.age");
        assert_eq!(outer_name(Some("box"), Some(3)).unwrap(), "box-3.age");
        assert_eq!(outer_name(Some("2027 q1"), None).unwrap(), "2027 q1.age");
        let long = outer_name(Some(&"z".repeat(400)), Some(12)).unwrap();
        assert!(long.ends_with("-12.age"));
        assert!(long.len() <= 200);
    }

    #[test]
    fn a_blank_outer_name_is_random() {
        for blank in [None, Some(""), Some("   "), Some(".age"), Some("/")] {
            let name = outer_name(blank, Some(1)).unwrap();
            assert_eq!(name.len(), OUTER_NAME_HEX_LENGTH + 4, "for {blank:?}");
            let stem = name.strip_suffix(".age").unwrap();
            assert!(stem.chars().all(|c| c.is_ascii_hexdigit()));
        }
        assert_ne!(random_outer_name().unwrap(), random_outer_name().unwrap());
    }

    #[test]
    fn a_restored_name_cannot_leave_its_folder() {
        assert_eq!(safe_file_name("report.pdf", "file"), "report.pdf");
        assert_eq!(safe_file_name("a b, c.tar.gz", "file"), "a b, c.tar.gz");
        assert_eq!(safe_file_name("../../etc/passwd", "file"), "passwd");
        assert_eq!(safe_file_name("/etc/passwd", "file"), "passwd");
        assert_eq!(safe_file_name("..\\..\\boot.ini", "file"), "boot.ini");
        for name in ["..", ".", "../..", "/", "", "   ", "a/.."] {
            assert_eq!(safe_file_name(name, "file"), "file", "for '{name}'");
        }
        assert_eq!(safe_file_name("..", "payload.bin"), "payload.bin");
        assert_eq!(
            safe_file_name(&"x".repeat(3000), "file").chars().count(),
            200
        );
        assert_eq!(safe_file_name("  report.pdf\n", "file"), "report.pdf");
        assert_eq!(safe_file_name("re\0port.pdf", "file"), "report.pdf");
    }
}
