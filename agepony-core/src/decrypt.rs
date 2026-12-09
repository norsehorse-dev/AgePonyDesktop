//! Streaming decryption.
//!
//! Same partial-output discipline as [`crate::encrypt`]: a failed decrypt must
//! not leave a truncated, unauthenticated plaintext on disk.

use crate::encrypt::TempOut;
use crate::error::{CoreError, Result, io_at};
use crate::{CHUNK, ProgressFn};
use age::armor::ArmoredReader;
use age::secrecy::SecretString;
use std::fs::{self, File};
use std::io::{BufReader, Read, Write};
use std::path::Path;

/// How to decrypt.
pub enum With<'a> {
    /// With one or more loaded identities.
    Identities(&'a [Box<dyn age::Identity + Send + Sync>]),
    /// With a passphrase (scrypt).
    Passphrase(SecretString),
}

/// Whether the file at `path` starts like an age file, binary or armored.
///
/// This is the routing question the Files screen asks about every drop, and it
/// is answered by reading the first bytes rather than by trusting the name. An
/// extension is a claim; the header is a fact. A real age file someone renamed
/// to `report.bak` still opens, and a text file someone called `notes.age` gets
/// sealed rather than fed to the decryptor to fail with a parse error.
///
/// Reads at most 64 bytes. A file that cannot be opened or read answers
/// `false`, which routes it to the seal group — where the encryptor will
/// produce a real error message about the unreadable file, instead of this
/// function inventing one of its own.
#[must_use]
pub fn looks_like_age_file(path: &Path) -> bool {
    use std::io::Read;
    let Ok(mut file) = File::open(path) else {
        return false;
    };
    let mut head = [0_u8; 64];
    let mut filled = 0;
    // Loop rather than one read: a single read may legally return short.
    while let Some(rest) = head.get_mut(filled..).filter(|r| !r.is_empty()) {
        match file.read(rest) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(_) => return false,
        }
    }
    crate::identity::looks_encrypted(head.get(..filled).unwrap_or_default())
}

/// What a decrypted file's signature turned out to be.
#[derive(Debug, Clone)]
pub enum SignatureCheck {
    /// No signature of any kind: an ordinary age file.
    Unsigned,
    /// A signature is present but could not be read (unknown version,
    /// malformed, does not open). Show it as a failed signature, never as
    /// unsigned.
    Unreadable(String),
    /// A signature was read and checked. `verdict.valid` says whether it held;
    /// whether the signer is trusted is the caller's question.
    Checked {
        /// The cryptographic result.
        verdict: crate::signing::Verdict,
        /// Which format carried it, and so what it covers.
        format: SignedFormat,
    },
}

impl SignatureCheck {
    /// True when there is any signature to report, good or bad.
    #[must_use]
    pub fn is_signed(&self) -> bool {
        !matches!(self, SignatureCheck::Unsigned)
    }
}

/// The signed-file formats AgePony reads (see `docs/SIGNATURE_FORMATS_v2.md`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignedFormat {
    /// `agepony.com/sig v1`: covers the plaintext only.
    StanzaV1,
    /// `agepony.com/sig v2`: covers the plaintext and the recipients.
    StanzaV2,
    /// `agepony-signed/1` bundle (passphrase files): covers the file only.
    BundleV1 {
        /// The name recorded in the bundle (not covered by a v1 signature).
        name: String,
    },
    /// `agepony-signed/2` bundle: covers the file and its name.
    BundleV2 {
        /// The name recorded in the bundle, covered by the signature.
        name: String,
    },
}

impl SignedFormat {
    /// One line on what the signature covers, for the verdict screen.
    #[must_use]
    pub fn covers(&self) -> &'static str {
        match self {
            SignedFormat::StanzaV2 => "Covers the file and who it was encrypted to.",
            SignedFormat::BundleV2 { .. } => "Covers the file and its name.",
            SignedFormat::StanzaV1 => {
                "Older signature (AgePony 5.0.0): covers the file, not who it was encrypted to."
            }
            SignedFormat::BundleV1 { .. } => {
                "Older signature (AgePony 5.0.0 or earlier): covers the file, not its name."
            }
        }
    }
}

/// What a decrypted file says its real name is ("Hide file name").
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HiddenName {
    /// The file hides no name: the outer name is the only one.
    None,
    /// The file carries a name that could not be read. The decrypt still
    /// succeeded; say so, and keep the outer name.
    Unreadable(String),
    /// The name sealed inside the file, already made safe for disk
    /// ([`crate::naming::safe_file_name`]).
    Found(String),
}

/// Everything a decrypt learned besides the plaintext.
#[derive(Debug, Clone)]
pub struct Decrypted {
    /// The signature the file carried, if any.
    pub signature: SignatureCheck,
    /// The name the file carried, if any.
    pub name: HiddenName,
}

/// The most header bytes read before the `---` MAC line. A real header is a
/// few kilobytes; a post-quantum stanza is about 1.6 KiB, so this still fits
/// well over a hundred PQ recipients. Android caps at 1 MiB
/// (`AgeHeader.MAX_HEADER_SIZE`), but the age crate re-parses its whole buffer
/// every time the header grows by a line, so its cost is quadratic in the
/// header size: at 1 MiB a crafted header ties up a core for minutes, at this
/// size for well under a second.
pub const MAX_HEADER_BYTES: u64 = 256 * 1024;

/// A reader that refuses to deliver more than a budget of bytes until
/// released. Wraps the file under the armor reader while the header parses.
struct HeaderCap<R> {
    inner: R,
    left: std::rc::Rc<std::cell::Cell<Option<u64>>>,
}

impl<R: Read> Read for HeaderCap<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self.left.get() {
            None => self.inner.read(buf),
            Some(0) => Err(std::io::Error::other(format!(
                "the age header is larger than {} KiB, which no real file needs",
                MAX_HEADER_BYTES / 1024
            ))),
            Some(left) => {
                let want = buf.len().min(usize::try_from(left).unwrap_or(usize::MAX));
                let slice = buf.get_mut(..want).unwrap_or_default();
                let n = self.inner.read(slice)?;
                self.left.set(Some(left.saturating_sub(n as u64)));
                Ok(n)
            }
        }
    }
}

/// Open an age decryptor over `input` with the header capped at
/// [`MAX_HEADER_BYTES`] (armored input gets the armor's 4/3 overhead plus
/// line breaks on top). The cap lifts once the header has parsed.
fn open_capped<'a, R: Read + 'a>(input: R) -> Result<age::Decryptor<impl Read + 'a>> {
    let left = std::rc::Rc::new(std::cell::Cell::new(Some(MAX_HEADER_BYTES * 3 / 2 + 4096)));
    let capped = HeaderCap {
        inner: input,
        left: std::rc::Rc::clone(&left),
    };
    // Whitespace before an armored file is allowed (age accepts it, and a
    // pasted or mailed file often has some). A binary age file starts with
    // its version line, never with whitespace, so skipping it is safe there.
    let mut buffered = BufReader::with_capacity(CHUNK, capped);
    skip_leading_whitespace(&mut buffered)?;
    let decryptor = age::Decryptor::new_buffered(ArmoredReader::new(buffered));
    left.set(None);
    Ok(decryptor?)
}

fn skip_leading_whitespace(reader: &mut impl std::io::BufRead) -> Result<()> {
    loop {
        let buf = reader.fill_buf()?;
        if buf.is_empty() {
            return Ok(());
        }
        let skip = buf
            .iter()
            .take_while(|b| matches!(b, b' ' | b'\t' | b'\r' | b'\n'))
            .count();
        let all = skip == buf.len();
        reader.consume(skip);
        if !all {
            return Ok(());
        }
    }
}

/// Captures the file key and header stanzas from whichever identity opens the
/// file, so the signature stanza can be opened afterwards. The `age` crate
/// exposes neither; `unwrap_stanzas` is handed both.
struct Capture<'a> {
    inner: &'a dyn age::Identity,
    got: &'a std::cell::RefCell<Option<Captured>>,
}

struct Captured {
    file_key: zeroize::Zeroizing<[u8; 16]>,
    stanzas: Vec<age_core::format::Stanza>,
}

impl age::Identity for Capture<'_> {
    fn unwrap_stanza(
        &self,
        stanza: &age_core::format::Stanza,
    ) -> Option<std::result::Result<age_core::format::FileKey, age::DecryptError>> {
        self.inner.unwrap_stanza(stanza)
    }

    fn unwrap_stanzas(
        &self,
        stanzas: &[age_core::format::Stanza],
    ) -> Option<std::result::Result<age_core::format::FileKey, age::DecryptError>> {
        use age::secrecy::ExposeSecret as _;
        let result = self.inner.unwrap_stanzas(stanzas);
        if let Some(Ok(file_key)) = &result {
            let copy = stanzas
                .iter()
                .map(|s| age_core::format::Stanza {
                    tag: s.tag.clone(),
                    args: s.args.clone(),
                    body: s.body.clone(),
                })
                .collect();
            *self.got.borrow_mut() = Some(Captured {
                file_key: zeroize::Zeroizing::new(*file_key.expose_secret()),
                stanzas: copy,
            });
        }
        result
    }
}

/// Stream the decrypted payload of `reader` into `sink`, hashing as it goes.
fn pump_out(
    reader: &mut dyn Read,
    sink: &mut dyn Write,
    total: u64,
    on_progress: ProgressFn<'_>,
) -> Result<crate::signing::MessageDigests> {
    // Zeroizing so a panic or an early return does not leave a chunk of
    // plaintext sitting in freed heap memory.
    let mut buf = zeroize::Zeroizing::new(vec![0_u8; CHUNK]);
    let mut done: u64 = 0;
    let mut digests = crate::signing::DigestWriter::new();
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        let chunk = buf.get(..n).ok_or_else(|| {
            CoreError::BareIo(std::io::Error::other("short read exceeded buffer"))
        })?;
        sink.write_all(chunk)?;
        digests.update(chunk);
        done = done.saturating_add(n as u64);
        // Denominator is the ciphertext length, so this reads slightly
        // pessimistic. Good enough for a progress bar, and it never exceeds 1.
        let frac = if total == 0 {
            1.0
        } else {
            (done as f32 / total as f32).clamp(0.0, 1.0)
        };
        if !on_progress(frac) {
            return Err(CoreError::Cancelled);
        }
    }
    Ok(digests.finish())
}

/// Decrypt `reader`'s header with `with`, returning the payload reader and
/// whatever the capture saw. Shared by the file and memory paths.
fn open_payload<'r, R: Read + 'r>(
    decryptor: age::Decryptor<R>,
    with: With<'_>,
    got: &std::cell::RefCell<Option<Captured>>,
) -> Result<age::stream::StreamReader<R>> {
    match with {
        With::Identities(ids) => {
            if ids.is_empty() {
                return Err(CoreError::NoIdentities);
            }
            let wrapped: Vec<Capture<'_>> = ids
                .iter()
                .map(|i| Capture {
                    inner: i.as_ref() as &dyn age::Identity,
                    got,
                })
                .collect();
            Ok(decryptor.decrypt(wrapped.iter().map(|c| c as &dyn age::Identity))?)
        }
        With::Passphrase(p) => {
            let guard = crate::passphrase::guarded_identity(p);
            Ok(decryptor.decrypt(std::iter::once(&guard as &dyn age::Identity))?)
        }
    }
}

/// Check the header signature stanza (if any) against the plaintext digests.
fn check_stanza(
    got: Option<&Captured>,
    digests: &crate::signing::MessageDigests,
) -> Result<SignatureCheck> {
    use crate::signing::stanza::{self, Opening};
    let Some(c) = got else {
        return Ok(SignatureCheck::Unsigned);
    };
    match stanza::open_header(c.file_key.as_ref(), &c.stanzas) {
        Opening::Absent => Ok(SignatureCheck::Unsigned),
        Opening::Unreadable(reason) => Ok(SignatureCheck::Unreadable(reason)),
        Opening::Opened {
            signature_armored,
            version,
            recipients_digest,
        } => {
            let sig = signature_armored.as_bytes();
            let checked = if version >= 2 {
                let m = stanza::v2_message(&digests.sha512, &recipients_digest);
                crate::signing::verify_detached(sig, &m, stanza::NAMESPACE_V2)
            } else {
                crate::signing::verify_digests(sig, digests, crate::signing::NAMESPACE)
            };
            match checked {
                Ok(verdict) => Ok(SignatureCheck::Checked {
                    verdict,
                    format: if version >= 2 {
                        SignedFormat::StanzaV2
                    } else {
                        SignedFormat::StanzaV1
                    },
                }),
                Err(_) => Ok(SignatureCheck::Unreadable(
                    "the signature stanza does not hold a valid SSH signature".to_owned(),
                )),
            }
        }
    }
}

/// The name stanza in the captured header, if any.
fn stanza_name(got: Option<&Captured>) -> HiddenName {
    use crate::naming::{self, Opening};
    let Some(c) = got else {
        return HiddenName::None;
    };
    match naming::open_header(c.file_key.as_ref(), &c.stanzas) {
        Opening::Absent => HiddenName::None,
        Opening::Unreadable(why) => HiddenName::Unreadable(why),
        Opening::Opened(name) => HiddenName::Found(naming::safe_file_name(&name, "file")),
    }
}

/// Move a decrypted file to the name it carried inside, next to where it was
/// written, without replacing anything. Returns where the file is now.
///
/// A name that cannot be used (the rename fails) is not an error: the file is
/// decrypted and stays where it was, under the outer name.
#[must_use]
pub fn restore_name(written: &Path, name: &str) -> std::path::PathBuf {
    let safe = crate::naming::safe_file_name(name, "file");
    if written
        .file_name()
        .is_some_and(|n| n.to_string_lossy() == safe)
    {
        return written.to_path_buf();
    }
    let dir = written.parent().unwrap_or_else(|| Path::new("."));
    let target = crate::encrypt::unique_path(&dir.join(safe));
    match fs::rename(written, &target) {
        Ok(()) => target,
        Err(_) => written.to_path_buf(),
    }
}

/// Decrypt `input` to `output`, and check any signature it carries.
///
/// Accepts both binary and ASCII-armored input; the armor reader detects which.
/// A signed passphrase file (an AgePony signed bundle) is unwrapped: `output`
/// receives the original file, not the bundle.
///
/// The plaintext is written before its signature can be checked (the
/// signature covers a hash of all of it), so a file that decrypts but fails
/// verification is still saved. The caller must show a failed or unreadable
/// signature loudly rather than treat a saved file as a verified one.
///
/// # Errors
///
/// [`CoreError::Decrypt`] for a wrong identity or a failed authentication tag,
/// [`CoreError::Io`] for filesystem trouble. In every error case the output
/// file is removed.
pub fn decrypt_file(
    input: &Path,
    output: &Path,
    with: With<'_>,
    on_progress: ProgressFn<'_>,
) -> Result<SignatureCheck> {
    Ok(decrypt_file_named(input, output, with, on_progress)?.signature)
}

/// [`decrypt_file`], also reporting the name the file carried inside ("Hide
/// file name"): a name stanza for a public-key file, a named bundle for a
/// passphrase file (unwrapped, so `output` receives the original file), or the
/// name recorded in a signed bundle.
///
/// The plaintext is still written to `output`. Moving it to the carried name
/// is the caller's step ([`restore_name`]), so a name that cannot be used
/// never turns a finished decrypt into a failure.
///
/// # Errors
///
/// As [`decrypt_file`], plus [`CoreError::HiddenName`] for a named bundle that
/// identifies itself and is damaged after that.
pub fn decrypt_file_named(
    input: &Path,
    output: &Path,
    with: With<'_>,
    on_progress: ProgressFn<'_>,
) -> Result<Decrypted> {
    let total = fs::metadata(input).map_err(io_at(input))?.len();
    let source = File::open(input).map_err(io_at(input))?;
    let decryptor = open_capped(source)?;
    let got = std::cell::RefCell::new(None);
    let mut reader = open_payload(decryptor, with, &got)?;

    let (guard, mut sink) = TempOut::create(output)?;
    let digests = pump_out(&mut reader, &mut sink, total, on_progress)?;
    sink.flush()?;
    sink.sync_all().map_err(io_at(output))?;
    drop(sink);

    let got = got.into_inner();
    let name = stanza_name(got.as_ref());
    let stanza_check = check_stanza(got.as_ref(), &digests)?;
    if stanza_check.is_signed() || name != HiddenName::None {
        // A header stanza of ours: the payload is the file itself.
        guard.commit()?;
        return Ok(Decrypted {
            signature: stanza_check,
            name,
        });
    }

    // No stanza. A signed passphrase file is a bundle: unwrap it into the
    // real output, and drop the intermediate.
    let tmp_path = guard.path().to_path_buf();
    if crate::archive::signed_bundle::sniff_file(&tmp_path) {
        let (out_guard, mut out_sink) = TempOut::create_alongside(output, "bundle")?;
        let tmp_file = File::open(&tmp_path).map_err(io_at(&tmp_path))?;
        let parsed = crate::archive::signed_bundle::parse_stream(
            BufReader::with_capacity(CHUNK, tmp_file),
            &mut out_sink,
        )?;
        out_sink.flush()?;
        out_sink.sync_all().map_err(io_at(output))?;
        drop(out_sink);
        if let Some(parsed) = parsed {
            drop(guard); // removes the intermediate bundle
            out_guard.commit()?;
            let signature = parsed.check();
            // The bundle records the file's name; it is the name to save
            // under when the outer one was hidden.
            let name = match &signature {
                SignatureCheck::Checked {
                    format: SignedFormat::BundleV1 { name } | SignedFormat::BundleV2 { name },
                    ..
                } => HiddenName::Found(crate::naming::safe_file_name(name, "file")),
                _ => HiddenName::None,
            };
            return Ok(Decrypted { signature, name });
        }
        drop(out_guard);
    }

    // An unsigned passphrase file that hides its name is a named bundle.
    if crate::archive::named_bundle::sniff_file(&tmp_path) {
        let (out_guard, mut out_sink) = TempOut::create_alongside(output, "named")?;
        let tmp_file = File::open(&tmp_path).map_err(io_at(&tmp_path))?;
        let found = crate::archive::named_bundle::parse_stream(
            BufReader::with_capacity(CHUNK, tmp_file),
            &mut out_sink,
        )?;
        out_sink.flush()?;
        out_sink.sync_all().map_err(io_at(output))?;
        drop(out_sink);
        if let Some(found) = found {
            drop(guard);
            out_guard.commit()?;
            return Ok(Decrypted {
                signature: SignatureCheck::Unsigned,
                name: HiddenName::Found(crate::naming::safe_file_name(&found, "file")),
            });
        }
        drop(out_guard);
    }

    guard.commit()?;
    Ok(Decrypted {
        signature: SignatureCheck::Unsigned,
        name: HiddenName::None,
    })
}

/// Decrypt a small age file held in memory, returning the plaintext in a
/// [`Zeroizing`] buffer.
///
/// For key material only — identity files and ported identities, which are a
/// few kilobytes. Real payloads stream to disk via [`decrypt_file`]; this
/// exists precisely so ported key material never touches the filesystem.
///
/// # Errors
///
/// [`CoreError::Decrypt`] if no identity matches or authentication fails.
pub fn decrypt_to_memory(
    bytes: &[u8],
    identities: &[Box<dyn age::Identity + Send + Sync>],
) -> Result<zeroize::Zeroizing<Vec<u8>>> {
    if identities.is_empty() {
        return Err(CoreError::NoIdentities);
    }
    let decryptor = open_capped(bytes)?;
    let mut reader =
        decryptor.decrypt(identities.iter().map(|i| i.as_ref() as &dyn age::Identity))?;

    let mut out = zeroize::Zeroizing::new(Vec::new());
    Read::read_to_end(&mut reader, &mut out)?;
    Ok(out)
}

/// Decrypt `ciphertext` held in memory to a [`Zeroizing`] plaintext buffer,
/// with identities or a passphrase.
///
/// This is the Text screen's counterpart to [`decrypt_file`]. Unlike
/// [`decrypt_to_memory`], which is identity-only and exists for key material, a
/// pasted note may just as well be passphrase-encrypted, so this takes the full
/// [`With`]. The result is [`Zeroizing`] because this is the one path where
/// plaintext returns to the UI rather than going straight to a file; the caller
/// must not copy it into a buffer that outlives use.
///
/// Accepts both binary and ASCII-armored input. Signatures are ignored; see
/// [`decrypt_bytes_checked`].
///
/// # Errors
///
/// [`CoreError::NoIdentities`] for an empty identity set, or
/// [`CoreError::Decrypt`] for a wrong identity/passphrase or a failed tag.
pub fn decrypt_bytes(ciphertext: &[u8], with: With<'_>) -> Result<zeroize::Zeroizing<Vec<u8>>> {
    Ok(decrypt_bytes_checked(ciphertext, with)?.0)
}

/// [`decrypt_bytes`], also checking any signature. A signed bundle (signed
/// passphrase text) is unwrapped: the returned plaintext is the payload.
///
/// # Errors
///
/// As [`decrypt_bytes`].
pub fn decrypt_bytes_checked(
    ciphertext: &[u8],
    with: With<'_>,
) -> Result<(zeroize::Zeroizing<Vec<u8>>, SignatureCheck)> {
    let (plaintext, got) = decrypt_bytes_named(ciphertext, with)?;
    Ok((plaintext, got.signature))
}

/// [`decrypt_bytes_checked`], also reporting the name the file carried inside
/// ("Hide file name"). The re-encrypting batch uses it so a hidden name
/// survives the upgrade.
///
/// # Errors
///
/// As [`decrypt_bytes`].
pub fn decrypt_bytes_named(
    ciphertext: &[u8],
    with: With<'_>,
) -> Result<(zeroize::Zeroizing<Vec<u8>>, Decrypted)> {
    let decryptor = open_capped(ciphertext)?;
    let got = std::cell::RefCell::new(None);
    let mut reader = open_payload(decryptor, with, &got)?;
    let mut out = zeroize::Zeroizing::new(Vec::new());
    Read::read_to_end(&mut reader, &mut out)?;

    let digests = crate::signing::MessageDigests::of(&out);
    let got = got.into_inner();
    let signature = check_stanza(got.as_ref(), &digests)?;
    let name = stanza_name(got.as_ref());
    if signature.is_signed() || name != HiddenName::None {
        return Ok((out, Decrypted { signature, name }));
    }
    if let Some(parsed) = crate::archive::signed_bundle::parse(&out) {
        let signature = parsed.check();
        let name = match &signature {
            SignatureCheck::Checked {
                format: SignedFormat::BundleV1 { name } | SignedFormat::BundleV2 { name },
                ..
            } => HiddenName::Found(crate::naming::safe_file_name(name, "file")),
            _ => HiddenName::None,
        };
        return Ok((
            zeroize::Zeroizing::new(parsed.payload),
            Decrypted { signature, name },
        ));
    }
    // A passphrase file that hides its name: the file, not its wrapper.
    if let Some(parsed) = crate::archive::named_bundle::parse(&out)? {
        return Ok((
            zeroize::Zeroizing::new(parsed.payload),
            Decrypted {
                signature: SignatureCheck::Unsigned,
                name: HiddenName::Found(crate::naming::safe_file_name(&parsed.name, "file")),
            },
        ));
    }
    Ok((
        out,
        Decrypted {
            signature: SignatureCheck::Unsigned,
            name: HiddenName::None,
        },
    ))
}

/// The conventional output path for decrypting `input`: strip a trailing
/// `.age`, or append `.decrypted` if there is nothing to strip.
#[must_use]
pub fn default_output_path(input: &Path) -> std::path::PathBuf {
    if input
        .extension()
        .is_some_and(|e| e.eq_ignore_ascii_case("age"))
    {
        input.with_extension("")
    } else {
        let mut s = input.as_os_str().to_os_string();
        s.push(".decrypted");
        s.into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_probe_believes_headers_and_not_names() {
        let dir = std::env::temp_dir().join("agepony-probe-test");
        let _ = fs::create_dir_all(&dir);

        // A real binary age file wearing the wrong name entirely.
        let renamed = dir.join("report.bak");
        fs::write(
            &renamed,
            include_bytes!("../tests/fixtures/x25519_hello.age"),
        )
        .expect("write fixture");
        assert!(
            looks_like_age_file(&renamed),
            "a renamed age file must probe true"
        );

        // An armored age file. The armor header is text, so this also proves
        // the probe is not just matching the binary magic.
        let armored = dir.join("armored.age");
        fs::write(
            &armored,
            b"-----BEGIN AGE ENCRYPTED FILE-----\nYWdlLWVuY3J5cHRpb24ub3JnL3Yx\n",
        )
        .expect("write armored");
        assert!(looks_like_age_file(&armored), "armored must probe true");

        // The lie in the other direction: a text file named like an age file.
        let impostor = dir.join("notes.age");
        fs::write(&impostor, b"shopping: oats, apples, horseshoes\n").expect("write impostor");
        assert!(
            !looks_like_age_file(&impostor),
            "a text file named .age must probe false"
        );

        // Shorter than the probe's buffer, and empty entirely.
        let tiny = dir.join("tiny.age");
        fs::write(&tiny, b"age").expect("write tiny");
        assert!(!looks_like_age_file(&tiny));
        let empty = dir.join("empty.age");
        fs::write(&empty, b"").expect("write empty");
        assert!(!looks_like_age_file(&empty));

        // Missing files answer false rather than erroring: the seal path will
        // produce the real complaint about an unreadable file.
        assert!(!looks_like_age_file(&dir.join("no-such-file")));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn text_round_trips_through_recipients() {
        let id = age::x25519::Identity::generate();
        let parsed = crate::recipient::parse(&id.to_public().to_string()).expect("recipient");
        let ct = crate::encrypt::encrypt_bytes(
            b"shopping: oats, apples, horseshoes",
            crate::encrypt::To::Recipients(std::slice::from_ref(&parsed)),
            true,
        )
        .expect("encrypt");
        // Armored output is meant to be copied, so it must be ASCII text.
        assert!(ct.starts_with(b"-----BEGIN AGE ENCRYPTED FILE-----"));

        let ids: Vec<Box<dyn age::Identity + Send + Sync>> = vec![Box::new(id)];
        let pt = decrypt_bytes(&ct, With::Identities(&ids)).expect("decrypt");
        assert_eq!(&pt[..], b"shopping: oats, apples, horseshoes");
    }

    #[test]
    fn text_round_trips_through_passphrase() {
        let ct = crate::encrypt::encrypt_bytes(
            b"correct horse",
            crate::encrypt::To::Passphrase(SecretString::from("battery staple".to_owned())),
            true,
        )
        .expect("encrypt");
        let pt = decrypt_bytes(
            &ct,
            With::Passphrase(SecretString::from("battery staple".to_owned())),
        )
        .expect("decrypt");
        assert_eq!(&pt[..], b"correct horse");

        assert!(
            decrypt_bytes(
                &ct,
                With::Passphrase(SecretString::from("wrong".to_owned()))
            )
            .is_err(),
            "a wrong passphrase must be refused"
        );
    }

    #[test]
    fn text_and_file_modes_are_the_same_format() {
        // Text encrypted in memory must open with the file decryptor, and a
        // file encrypted to disk must open with the in-memory decryptor:
        // proof the two paths are one format, not two.
        let id = age::x25519::Identity::generate();
        let parsed = crate::recipient::parse(&id.to_public().to_string()).expect("recipient");
        let ids: Vec<Box<dyn age::Identity + Send + Sync>> = vec![Box::new(id)];

        let dir = std::env::temp_dir().join("agepony-text-file-parity");
        let _ = fs::create_dir_all(&dir);

        // in-memory encrypt -> file decrypt
        let ct = crate::encrypt::encrypt_bytes(
            b"one format",
            crate::encrypt::To::Recipients(std::slice::from_ref(&parsed)),
            false,
        )
        .expect("encrypt bytes");
        let ct_path = dir.join("mem.age");
        fs::write(&ct_path, &ct).expect("write ct");
        let out_path = dir.join("mem.out");
        decrypt_file(&ct_path, &out_path, With::Identities(&ids), &mut |_| true)
            .expect("file decrypt of in-memory ciphertext");
        assert_eq!(fs::read(&out_path).expect("read out"), b"one format");

        // file encrypt -> in-memory decrypt
        let plain_path = dir.join("plain.txt");
        fs::write(&plain_path, b"other way").expect("write plain");
        let file_ct = dir.join("plain.txt.age");
        crate::encrypt::encrypt_file(
            &plain_path,
            &file_ct,
            crate::encrypt::To::Recipients(std::slice::from_ref(&parsed)),
            false,
            &mut |_| true,
        )
        .expect("file encrypt");
        let pt = decrypt_bytes(
            &fs::read(&file_ct).expect("read ct"),
            With::Identities(&ids),
        )
        .expect("in-memory decrypt of file ciphertext");
        assert_eq!(&pt[..], b"other way");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn dot_age_is_stripped() {
        assert_eq!(
            default_output_path(Path::new("/a/report.pdf.age")),
            Path::new("/a/report.pdf")
        );
    }

    #[test]
    fn armored_txt_gets_a_suffix_rather_than_losing_its_extension() {
        assert_eq!(
            default_output_path(Path::new("/a/note.txt")),
            Path::new("/a/note.txt.decrypted")
        );
    }
}
