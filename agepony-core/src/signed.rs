//! Encrypt and sign in one step (AgePony 5.0.1 formats, Desktop 3.0.0).
//!
//! Public-key recipients get a v2 signature stanza in the age header
//! ([`crate::signing::stanza`]); plain age still decrypts the file and gets the
//! original bytes. A passphrase file cannot carry the stanza (age requires an
//! scrypt stanza to stand alone), so it becomes a v2 signed bundle
//! ([`crate::archive::signed_bundle`]) encrypted to the passphrase.
//!
//! The signature covers a hash of the whole plaintext, and the header that
//! carries it comes before the payload, so a file is read twice: once to hash
//! and sign, once to encrypt. The second pass hashes again and refuses to
//! finish if the file changed in between.
//!
//! Signing itself is a callback, so this module never sees a private key: the
//! app passes a closure over its signing store.

use crate::encrypt::TempOut;
use crate::error::{CoreError, Result, io_at};
use crate::recipient::Parsed;
use crate::signing::stanza;
use crate::{CHUNK, ProgressFn};
use age::armor::{ArmoredWriter, Format};
use age::secrecy::{ExposeSecret as _, SecretString};
use age_core::format::{FileKey, Stanza};
use sha2::{Digest as _, Sha512};
use std::fs::{self, File};
use std::io::{BufReader, Read, Write};
use std::path::Path;

/// Makes an armored SSHSIG over `message` under `namespace`.
pub type Signer<'a> = &'a dyn Fn(&[u8], &str) -> Result<String>;

/// Opens the plaintext from its start. Signing reads it twice (once to hash,
/// once to encrypt), so a signed encrypt takes a way to open it rather than
/// one reader: a file, or a folder streamed as an archive.
pub type Opener<'a> = &'a dyn Fn() -> Result<Box<dyn Read + 'a>>;

/// Wrap a fresh file key to every recipient and return it with the header
/// stanzas. With `hide_name`, an `agepony.com/name` stanza sealing that name
/// follows the recipients' stanzas ([`crate::naming`]).
///
/// This is the header AgePony writes itself (see [`crate::agev1`]) rather than
/// through the `age` crate, which can add neither a name stanza nor a
/// signature stanza: both need the file key.
pub(crate) fn wrap(
    recipients: &[Parsed],
    hide_name: Option<&str>,
) -> Result<(zeroize::Zeroizing<[u8; 16]>, Vec<Stanza>)> {
    if recipients.is_empty() {
        return Err(CoreError::NoRecipients);
    }
    let pq = recipients
        .iter()
        .filter(|r| r.kind.is_post_quantum())
        .count();
    if pq != 0 && pq != recipients.len() {
        return Err(CoreError::MixedPostQuantum);
    }

    let fk = crate::agev1::new_file_key()?;
    let file_key = FileKey::new(Box::new(*fk));
    let mut stanzas = Vec::new();
    let mut control = None;
    for r in recipients {
        let (mut s, labels) = r.recipient.wrap_file_key(&file_key)?;
        // The same rule age's Encryptor applies: identical label sets.
        match &control {
            None => control = Some(labels),
            Some(first) if *first != labels => {
                return Err(CoreError::Encrypt(
                    age::EncryptError::IncompatibleRecipients {
                        l_labels: first.clone(),
                        r_labels: labels,
                    },
                ));
            }
            Some(_) => {}
        }
        stanzas.append(&mut s);
    }
    if stanzas.iter().any(|s| s.tag == "scrypt") {
        return Err(CoreError::Encrypt(
            age::EncryptError::MixedRecipientAndPassphrase,
        ));
    }
    if stanzas
        .iter()
        .any(|s| s.tag == stanza::TYPE || s.tag == crate::naming::TYPE)
    {
        return Err(CoreError::SignedFile(
            "a recipient produced one of AgePony's own stanzas".to_owned(),
        ));
    }
    if let Some(name) = hide_name {
        stanzas.push(crate::naming::seal(file_key.expose_secret(), name)?);
    }
    Ok((fk, stanzas))
}

/// [`wrap`], then sign the v2 message and append the signature stanza. The
/// signature covers every other stanza, a name stanza included.
fn prepare(
    recipients: &[Parsed],
    plaintext_sha512: &[u8; 64],
    signer: Signer<'_>,
    hide_name: Option<&str>,
) -> Result<(zeroize::Zeroizing<[u8; 16]>, Vec<Stanza>)> {
    let (fk, mut stanzas) = wrap(recipients, hide_name)?;
    let file_key = FileKey::new(Box::new(*fk));

    let message = stanza::v2_message(plaintext_sha512, &stanza::recipients_digest(&stanzas));
    let signature = signer(&message, stanza::NAMESPACE_V2)?;
    // A wiring check, not a trust decision: a signature over the wrong message
    // or namespace fails here instead of on the recipient's phone.
    let check =
        crate::signing::verify_detached(signature.as_bytes(), &message, stanza::NAMESPACE_V2)?;
    if !check.valid {
        return Err(CoreError::SignedFile(format!(
            "the signature does not cover this file: {}",
            check.reason.unwrap_or_default()
        )));
    }
    stanzas.push(stanza::seal_v2(file_key.expose_secret(), &signature)?);
    Ok((fk, stanzas))
}

/// SHA-512 of a plaintext, with progress over the first half of the bar.
fn hash_reader(reader: &mut dyn Read, total: u64, on_progress: ProgressFn<'_>) -> Result<[u8; 64]> {
    let mut hasher = Sha512::new();
    let mut buf = zeroize::Zeroizing::new(vec![0_u8; CHUNK]);
    let mut done = 0_u64;
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(buf.get(..n).unwrap_or_default());
        done = done.saturating_add(n as u64);
        let frac = if total == 0 {
            0.5
        } else {
            0.5 * (done as f32 / total as f32).clamp(0.0, 1.0)
        };
        if !on_progress(frac) {
            return Err(CoreError::Cancelled);
        }
    }
    Ok(hasher.finalize().into())
}

/// Encrypt `input` to `output` for `recipients`, signed with a v2 stanza.
///
/// # Errors
///
/// Recipient errors as for [`crate::encrypt::encrypt_file`], a signing failure,
/// [`CoreError::SignedFile`] if the file changed between the two passes, or
/// I/O. No output is left behind on any error.
pub fn encrypt_file(
    input: &Path,
    output: &Path,
    recipients: &[Parsed],
    armor: bool,
    signer: Signer<'_>,
    on_progress: ProgressFn<'_>,
) -> Result<()> {
    encrypt_file_named(input, output, recipients, armor, signer, None, on_progress)
}

/// [`encrypt_file`], optionally hiding the file's name: with `hide_name` the
/// header also carries that name in an `agepony.com/name` stanza, covered by
/// the signature, and `output` is expected to be a name that gives nothing
/// away ([`crate::naming::outer_name`]).
///
/// # Errors
///
/// As [`encrypt_file`].
pub fn encrypt_file_named(
    input: &Path,
    output: &Path,
    recipients: &[Parsed],
    armor: bool,
    signer: Signer<'_>,
    hide_name: Option<&str>,
    on_progress: ProgressFn<'_>,
) -> Result<()> {
    let total = fs::metadata(input).map_err(io_at(input))?.len();
    let open = || -> Result<Box<dyn Read>> {
        Ok(Box::new(BufReader::with_capacity(
            CHUNK,
            File::open(input).map_err(io_at(input))?,
        )))
    };
    encrypt_stream_named(
        &open,
        total,
        output,
        recipients,
        armor,
        signer,
        hide_name,
        on_progress,
    )
}

/// [`encrypt_file_named`] for any plaintext that can be opened twice, `total`
/// bytes long: what a folder archive goes through.
///
/// # Errors
///
/// As [`encrypt_file`].
#[expect(
    clippy::too_many_arguments,
    reason = "one call site per plaintext shape"
)]
pub fn encrypt_stream_named(
    open: Opener<'_>,
    total: u64,
    output: &Path,
    recipients: &[Parsed],
    armor: bool,
    signer: Signer<'_>,
    hide_name: Option<&str>,
    on_progress: ProgressFn<'_>,
) -> Result<()> {
    let sha = hash_reader(&mut *open()?, total, on_progress)?;
    let (fk, stanzas) = prepare(recipients, &sha, signer, hide_name)?;

    let mut reader = open()?;
    let (guard, sink) = TempOut::create(output)?;
    let mut second = Sha512::new();
    let mut progress = |done: u64| {
        let frac = if total == 0 {
            1.0
        } else {
            0.5 + 0.5 * (done as f32 / total as f32).clamp(0.0, 1.0)
        };
        on_progress(frac)
    };

    let sink = if armor {
        let mut armored = ArmoredWriter::wrap_output(sink, Format::AsciiArmor)?;
        write_body(
            &mut armored,
            &stanzas,
            &fk,
            &mut reader,
            Some(&mut second),
            &mut progress,
        )?;
        armored.finish()?
    } else {
        let mut sink = sink;
        write_body(
            &mut sink,
            &stanzas,
            &fk,
            &mut reader,
            Some(&mut second),
            &mut progress,
        )?;
        sink
    };
    let digest: [u8; 64] = second.finalize().into();
    if digest != sha {
        return Err(CoreError::SignedFile(
            "the file changed while it was being encrypted; try again".to_owned(),
        ));
    }
    let mut sink = sink;
    sink.flush()?;
    sink.sync_all().map_err(io_at(output))?;
    guard.commit()
}

pub(crate) fn write_body(
    out: &mut dyn Write,
    stanzas: &[Stanza],
    fk: &[u8; 16],
    reader: &mut dyn Read,
    mut hasher: Option<&mut Sha512>,
    progress: &mut dyn FnMut(u64) -> bool,
) -> Result<()> {
    out.write_all(&crate::agev1::header(stanzas, fk)?)?;
    let mut payload = crate::agev1::PayloadWriter::new(&mut *out, fk)?;
    let mut buf = zeroize::Zeroizing::new(vec![0_u8; CHUNK]);
    let mut done = 0_u64;
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        let chunk = buf.get(..n).unwrap_or_default();
        if let Some(h) = hasher.as_deref_mut() {
            h.update(chunk);
        }
        payload.write_all(chunk)?;
        done = done.saturating_add(n as u64);
        if !progress(done) {
            return Err(CoreError::Cancelled);
        }
    }
    payload.finish()?;
    Ok(())
}

/// Encrypt `plaintext` held in memory, signed with a v2 stanza. The Text
/// screen's path.
///
/// # Errors
///
/// As [`encrypt_file`], minus I/O.
pub fn encrypt_bytes(
    plaintext: &[u8],
    recipients: &[Parsed],
    armor: bool,
    signer: Signer<'_>,
) -> Result<Vec<u8>> {
    encrypt_bytes_named(plaintext, recipients, armor, signer, None)
}

/// [`encrypt_bytes`], optionally hiding a name in the header (the multi-file
/// archive with Hide file name on). See [`encrypt_file_named`].
///
/// # Errors
///
/// As [`encrypt_bytes`].
pub fn encrypt_bytes_named(
    plaintext: &[u8],
    recipients: &[Parsed],
    armor: bool,
    signer: Signer<'_>,
    hide_name: Option<&str>,
) -> Result<Vec<u8>> {
    let sha: [u8; 64] = Sha512::digest(plaintext).into();
    let (fk, stanzas) = prepare(recipients, &sha, signer, hide_name)?;
    let mut hasher = Sha512::new();
    let mut reader = plaintext;
    let mut never_cancel = |_| true;
    if armor {
        let mut armored = ArmoredWriter::wrap_output(Vec::new(), Format::AsciiArmor)?;
        write_body(
            &mut armored,
            &stanzas,
            &fk,
            &mut reader,
            Some(&mut hasher),
            &mut never_cancel,
        )?;
        Ok(armored.finish()?)
    } else {
        let mut out = Vec::new();
        write_body(
            &mut out,
            &stanzas,
            &fk,
            &mut reader,
            Some(&mut hasher),
            &mut never_cancel,
        )?;
        Ok(out)
    }
}

/// Encrypt `input` to a passphrase, signed: a v2 bundle recording
/// `original_name`, streamed into a passphrase age file.
///
/// # Errors
///
/// As [`encrypt_file`].
pub fn encrypt_file_passphrase(
    input: &Path,
    output: &Path,
    passphrase: SecretString,
    original_name: &str,
    armor: bool,
    signer: Signer<'_>,
    on_progress: ProgressFn<'_>,
) -> Result<()> {
    let total = fs::metadata(input).map_err(io_at(input))?.len();
    let open = || -> Result<Box<dyn Read>> {
        Ok(Box::new(BufReader::with_capacity(
            CHUNK,
            File::open(input).map_err(io_at(input))?,
        )))
    };
    encrypt_stream_passphrase(
        &open,
        total,
        output,
        passphrase,
        original_name,
        armor,
        signer,
        on_progress,
    )
}

/// [`encrypt_file_passphrase`] for any plaintext that can be opened twice.
///
/// # Errors
///
/// As [`encrypt_file`].
#[expect(
    clippy::too_many_arguments,
    reason = "one call site per plaintext shape"
)]
pub fn encrypt_stream_passphrase(
    open: Opener<'_>,
    total: u64,
    output: &Path,
    passphrase: SecretString,
    original_name: &str,
    armor: bool,
    signer: Signer<'_>,
    on_progress: ProgressFn<'_>,
) -> Result<()> {
    use crate::archive::signed_bundle as bundle;
    let sha = hash_reader(&mut *open()?, total, on_progress)?;
    let manifest = bundle::manifest_v2(original_name);
    let message = bundle::v2_message(&manifest, &sha);
    let signature = signer(&message, bundle::NAMESPACE_V2)?;
    let check =
        crate::signing::verify_detached(signature.as_bytes(), &message, bundle::NAMESPACE_V2)?;
    if !check.valid {
        return Err(CoreError::SignedFile(format!(
            "the signature does not cover this file: {}",
            check.reason.unwrap_or_default()
        )));
    }

    let encryptor = crate::passphrase::encryptor(passphrase)?;
    let mut reader = open()?;
    let mut counted = ProgressReader {
        inner: &mut reader,
        done: 0,
        total,
        on_progress,
        cancelled: false,
    };
    let (guard, sink) = TempOut::create(output)?;
    let (digest, sink) = if armor {
        let armored = ArmoredWriter::wrap_output(sink, Format::AsciiArmor)?;
        let mut w = encryptor.wrap_output(armored)?;
        let d = bundle::write_stream_v2(&mut w, &manifest, &mut counted, total, &signature);
        let d = check_cancel(d, counted.cancelled)?;
        (d, w.finish()?.finish()?)
    } else {
        let mut w = encryptor.wrap_output(sink)?;
        let d = bundle::write_stream_v2(&mut w, &manifest, &mut counted, total, &signature);
        let d = check_cancel(d, counted.cancelled)?;
        (d, w.finish()?)
    };
    if digest != sha {
        return Err(CoreError::SignedFile(
            "the file changed while it was being encrypted; try again".to_owned(),
        ));
    }
    let mut sink = sink;
    sink.flush()?;
    sink.sync_all().map_err(io_at(output))?;
    guard.commit()
}

fn check_cancel(r: Result<[u8; 64]>, cancelled: bool) -> Result<[u8; 64]> {
    if cancelled {
        return Err(CoreError::Cancelled);
    }
    r
}

/// A reader that reports progress over the second half of the bar and turns a
/// cancel into an I/O error (the bundle writer only sees a `Read`).
struct ProgressReader<'a, 'p> {
    inner: &'a mut dyn Read,
    done: u64,
    total: u64,
    on_progress: ProgressFn<'p>,
    cancelled: bool,
}

impl Read for ProgressReader<'_, '_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.done = self.done.saturating_add(n as u64);
        let frac = if self.total == 0 {
            1.0
        } else {
            0.5 + 0.5 * (self.done as f32 / self.total as f32).clamp(0.0, 1.0)
        };
        if !(self.on_progress)(frac) {
            self.cancelled = true;
            return Err(std::io::Error::other("cancelled"));
        }
        Ok(n)
    }
}

/// Encrypt text to a passphrase, signed: a v2 bundle in memory.
///
/// # Errors
///
/// As [`encrypt_bytes`].
pub fn encrypt_bytes_passphrase(
    plaintext: &[u8],
    passphrase: SecretString,
    original_name: &str,
    armor: bool,
    signer: Signer<'_>,
) -> Result<Vec<u8>> {
    use crate::archive::signed_bundle as bundle;
    let sha: [u8; 64] = Sha512::digest(plaintext).into();
    let manifest = bundle::manifest_v2(original_name);
    let message = bundle::v2_message(&manifest, &sha);
    let signature = signer(&message, bundle::NAMESPACE_V2)?;
    let check =
        crate::signing::verify_detached(signature.as_bytes(), &message, bundle::NAMESPACE_V2)?;
    if !check.valid {
        return Err(CoreError::SignedFile(format!(
            "the signature does not cover this text: {}",
            check.reason.unwrap_or_default()
        )));
    }
    let tar = zeroize::Zeroizing::new(bundle::build_v2(original_name, plaintext, &signature)?);
    crate::encrypt::encrypt_bytes(&tar, crate::encrypt::To::Passphrase(passphrase), armor)
}
