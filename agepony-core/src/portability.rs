//! Moving keys and backing everything up, in the formats the phones use.
//!
//! Two containers, both small USTAR archives that travel inside an ordinary
//! age file, so neither depends on AgePony being there to open it:
//!
//! ```text
//! agepony.com/transfer v1     agepony.com/backup v1
//!   FORMAT                      FORMAT
//!   identities.txt              identities.txt
//!   ssh/<name>                  ssh/<name>
//!   agepony.json                agepony.json
//!                               notes.json
//!                               settings.json
//! ```
//!
//! `identities.txt` is a standard age identity file (`age -i` takes it as it
//! is). `agepony.json` is the apps' own metadata: names, recipients and
//! trusted signers, in the record shapes of the phones' vault ([`records`]).
//! A reader takes `agepony.json` when it parses and falls back to
//! `identities.txt` and `ssh/` only when it does not, so Desktop writes the
//! phones' records and reads both.
//!
//! This module is the formats and the conversions between those records and
//! what Desktop stores. It does no I/O and decides nothing about what may be
//! imported: the app shows the user what a file holds first.
//!
//! Byte for byte the phones' `portability/` package (`KeyTransfer`,
//! `TransferCode`, `BackupFile`, `PaperBackup`) and the JSON of
//! `KeyPortability` and `FullBackup`.

use crate::archive::tar;
use crate::error::{CoreError, Result};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use zeroize::Zeroizing;

/// The FORMAT line of a key transfer.
pub const TRANSFER_FORMAT: &str = "agepony.com/transfer v1";
/// The FORMAT line of a full backup.
pub const BACKUP_FORMAT: &str = "agepony.com/backup v1";
const BACKUP_PREFIX: &str = "agepony.com/backup v";
const BACKUP_VERSION: u32 = 1;
/// What Desktop writes in `agepony.json`'s `app` field.
pub const APP_NAME: &str = "AgePony Desktop";

const FORMAT_FILE: &str = "FORMAT";
const IDENTITIES_FILE: &str = "identities.txt";
const METADATA_FILE: &str = "agepony.json";
const NOTES_FILE: &str = "notes.json";
const SETTINGS_FILE: &str = "settings.json";
const SSH_DIR: &str = "ssh/";
const MAX_ENTRIES: usize = 512;
/// Largest backup or transfer opened: it is decrypted in memory.
pub const MAX_BYTES: usize = 32 * 1024 * 1024;

fn bad(why: impl Into<String>) -> CoreError {
    CoreError::Portability(why.into())
}

// ---------------------------------------------------------------- records ---

/// The JSON records of `agepony.json`, `notes.json` and `settings.json`, in
/// the shapes the phones' vaults use. Field names are theirs.
pub mod records {
    use super::{Deserialize, Serialize};

    /// One identity. `type` decides what the two key fields hold:
    ///
    /// | type | publicKeyB64 | privateKeyB64 |
    /// |---|---|---|
    /// | `x25519` | 32 bytes | 32 bytes |
    /// | `mlkem768x25519` | the recipient's bytes | the 32-byte seed |
    /// | `sshEd25519` | 32-byte Ed25519 key | 32-byte seed |
    /// | `sshRSA` | the `ssh-rsa …` line, UTF-8 | the OpenSSH PEM, UTF-8 |
    ///
    /// The other types (hardware, YubiKey, security keys) are pointers into a
    /// device Desktop 3.0.0 does not drive.
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(rename_all = "camelCase")]
    pub struct Identity {
        /// Opaque id; made new by whoever imports the record.
        pub id: String,
        /// The key's name.
        pub name: String,
        /// The key type.
        #[serde(rename = "type")]
        pub kind: String,
        /// See the table above.
        pub public_key_b64: String,
        /// See the table above.
        pub private_key_b64: String,
        /// An SSH key's comment.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub ssh_comment: Option<String>,
        /// Android only; never set on the wire.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub keystore_alias: Option<String>,
        /// Milliseconds since the epoch.
        pub created_at: i64,
        /// A YubiKey's PIN policy; carried through untouched.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub pin_policy: Option<String>,
    }

    /// One saved recipient.
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(rename_all = "camelCase")]
    pub struct Recipient {
        /// Opaque id.
        pub id: String,
        /// The recipient's name.
        pub name: String,
        /// `x25519`, `mlkem768x25519`, `sshEd25519`, `sshRSA`, `yubikeyP256`,
        /// `tag`, `tagPQ` or `fido2Hmac`.
        #[serde(rename = "type")]
        pub kind: String,
        /// The recipient's bytes; for `sshRSA` the public-key line as UTF-8.
        pub public_key_b64: String,
        /// An SSH key's comment.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub ssh_comment: Option<String>,
        /// Where it came from: `pasteAge`, `pasteSSH`, `qrScan`, `github` or
        /// `derivedFromIdentity`.
        pub source: String,
        /// Free text about the source.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub source_metadata: Option<String>,
        /// Milliseconds since the epoch.
        pub created_at: i64,
    }

    /// One trusted signer.
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(rename_all = "camelCase")]
    pub struct Signer {
        /// Opaque id.
        pub id: String,
        /// The signer's name (the `allowed_signers` principal).
        pub name: String,
        /// The SSH key type.
        pub key_type: String,
        /// The public key's SSH wire form.
        pub public_key_wire_b64: String,
        /// The key's comment.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub comment: Option<String>,
        /// `pasteKey`, `importAllowedSigners`, `fromRecipient` or
        /// `fromVerification`.
        pub source: String,
        /// Milliseconds since the epoch.
        pub created_at: i64,
        /// The `allowed_signers` options, as written.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub options: Option<String>,
    }

    /// One note: its body is an age file under the note's own passphrase.
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(rename_all = "camelCase")]
    pub struct Note {
        /// The note's id. A restore skips an id it already holds.
        pub id: String,
        /// The title, in the clear inside the backup.
        pub title: String,
        /// The encrypted body.
        pub body_ciphertext_b64: String,
        /// Milliseconds since the epoch.
        pub created_at: i64,
        /// Milliseconds since the epoch.
        pub updated_at: i64,
    }

    /// `agepony.json`.
    #[derive(Debug, Clone, Default, Serialize, Deserialize)]
    pub struct Metadata {
        /// The transfer format line (also in a backup's `agepony.json`).
        pub format: String,
        /// Which app wrote it.
        pub app: String,
        /// Identities.
        pub identities: Vec<Identity>,
        /// Saved recipients.
        pub recipients: Vec<Recipient>,
        /// Trusted signers.
        pub signers: Vec<Signer>,
    }

    /// `settings.json`: every field optional, unknown fields ignored. A reader
    /// applies what it has a setting for.
    #[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
    #[serde(rename_all = "camelCase")]
    pub struct Settings {
        /// A language tag (`de`, `pt-BR`).
        #[serde(skip_serializing_if = "Option::is_none")]
        pub language: Option<String>,
        /// Lock after this many seconds without input.
        #[serde(skip_serializing_if = "Option::is_none")]
        pub auto_lock_seconds: Option<i64>,
        /// Armor encrypted files by default.
        #[serde(skip_serializing_if = "Option::is_none")]
        pub armor: Option<bool>,
        /// Hide file names by default.
        #[serde(skip_serializing_if = "Option::is_none")]
        pub hide_file_name: Option<bool>,
    }
}

/// Unix milliseconds for an RFC 3339 time, or now if it does not parse.
#[must_use]
pub fn millis_of(rfc3339: &str) -> i64 {
    chrono::DateTime::parse_from_rfc3339(rfc3339).map_or_else(
        |_| crate::clock::now_unix() * 1000,
        |t| t.timestamp_millis(),
    )
}

/// The RFC 3339 form of Unix milliseconds, as Desktop's stores keep times.
#[must_use]
pub fn rfc3339_of(millis: i64) -> String {
    crate::clock::from_unix_seconds(u64::try_from(millis / 1000).unwrap_or(0))
}

// ----------------------------------------------------------------- bundle ---

/// The entries a transfer and a backup share.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Bundle {
    /// `identities.txt`; may be empty.
    pub identities_txt: String,
    /// OpenSSH private keys: file name, PEM text.
    pub ssh_keys: Vec<(String, String)>,
    /// `agepony.json`, opaque here.
    pub metadata_json: String,
}

/// One entry of an age identity file.
#[derive(Debug, Clone)]
pub struct IdentityLine {
    /// The `# name:` comment.
    pub name: String,
    /// The `# public key:` comment.
    pub public_key: String,
    /// The secret key line.
    pub secret_key: Zeroizing<String>,
    /// The `# created:` comment.
    pub created: Option<String>,
}

fn one_line(s: &str) -> String {
    s.replace(['\n', '\r'], " ").trim().to_owned()
}

/// Render `lines` as a standard age identity file. Without
/// `include_public_key` the `# public key:` comment is left out: for a
/// post-quantum key it is about 2000 characters, too much for a paper backup's
/// QR code, and it can be derived from the secret key.
#[must_use]
pub fn identity_file(lines: &[IdentityLine], include_public_key: bool) -> Zeroizing<String> {
    let mut out = Zeroizing::new(String::new());
    for l in lines {
        if !l.name.trim().is_empty() {
            out.push_str(&format!("# name: {}\n", one_line(&l.name)));
        }
        if let Some(created) = &l.created {
            out.push_str(&format!("# created: {created}\n"));
        }
        if include_public_key {
            out.push_str(&format!("# public key: {}\n", l.public_key));
        }
        out.push_str(&l.secret_key);
        out.push_str("\n\n");
    }
    out
}

/// The secret-key lines of an identity file, in order, upper-cased, each with
/// the `# name:` comment that preceded it.
#[must_use]
pub fn secret_keys(identity_file: &str) -> Vec<(Option<String>, Zeroizing<String>)> {
    let mut out = Vec::new();
    let mut pending: Option<String> = None;
    for raw in identity_file.lines() {
        let line = raw.trim();
        if let Some(name) = line.strip_prefix("# name:") {
            pending = Some(name.trim().to_owned());
        } else if line.to_ascii_uppercase().starts_with("AGE-SECRET-KEY-") {
            out.push((pending.take(), Zeroizing::new(line.to_ascii_uppercase())));
        }
    }
    out
}

fn safe_ssh_name(name: &str) -> String {
    let cleaned: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                c
            } else {
                '_'
            }
        })
        .collect();
    let cleaned: String = cleaned
        .trim_matches(|c| c == '.' || c == '_')
        .chars()
        .take(60)
        .collect();
    if cleaned.is_empty() {
        "key".to_owned()
    } else {
        cleaned
    }
}

fn format_entry(line: &str) -> tar::Entry {
    tar::Entry {
        name: FORMAT_FILE.to_owned(),
        data: format!("{line}\n").into_bytes(),
    }
}

fn bundle_entries(bundle: &Bundle) -> Vec<tar::Entry> {
    let mut entries = vec![tar::Entry {
        name: IDENTITIES_FILE.to_owned(),
        data: bundle.identities_txt.as_bytes().to_vec(),
    }];
    let mut used = std::collections::HashSet::new();
    for (name, pem) in &bundle.ssh_keys {
        let base = safe_ssh_name(name);
        let mut unique = base.clone();
        let mut n = 2;
        while !used.insert(unique.clone()) {
            unique = format!("{base}-{n}");
            n += 1;
        }
        entries.push(tar::Entry {
            name: format!("{SSH_DIR}{unique}"),
            data: pem.as_bytes().to_vec(),
        });
    }
    entries.push(tar::Entry {
        name: METADATA_FILE.to_owned(),
        data: bundle.metadata_json.as_bytes().to_vec(),
    });
    entries
}

fn text_of(entries: &[tar::Entry], name: &str) -> String {
    entries
        .iter()
        .find(|e| e.name == name)
        .map(|e| String::from_utf8_lossy(&e.data).into_owned())
        .unwrap_or_default()
}

fn bundle_of(entries: &[tar::Entry]) -> Bundle {
    Bundle {
        identities_txt: text_of(entries, IDENTITIES_FILE),
        ssh_keys: entries
            .iter()
            .filter_map(|e| {
                let name = e.name.strip_prefix(SSH_DIR).filter(|n| !n.is_empty())?;
                Some((
                    name.to_owned(),
                    String::from_utf8_lossy(&e.data).into_owned(),
                ))
            })
            .collect(),
        metadata_json: text_of(entries, METADATA_FILE),
    }
}

fn format_line(entries: &[tar::Entry]) -> Option<String> {
    entries
        .iter()
        .find(|e| e.name == FORMAT_FILE)
        .map(|e| String::from_utf8_lossy(&e.data).trim().to_owned())
}

/// A key transfer's tar.
///
/// # Errors
///
/// If an entry is too large for a tar entry.
pub fn pack_transfer(bundle: &Bundle) -> Result<Vec<u8>> {
    let mut entries = vec![format_entry(TRANSFER_FORMAT)];
    entries.extend(bundle_entries(bundle));
    tar::create(&entries)
}

/// Read a key transfer's tar.
///
/// # Errors
///
/// [`CoreError::Portability`] if it is not a transfer, or one in a format this
/// version does not read.
pub fn unpack_transfer(tarball: &[u8]) -> Result<Bundle> {
    let entries = tar::extract(tarball)
        .map_err(|_| bad("This isn't an AgePony key transfer (not a valid archive)."))?;
    if entries.len() > MAX_ENTRIES {
        return Err(bad("The transfer has too many entries."));
    }
    match format_line(&entries).as_deref() {
        None => Err(bad("This isn't an AgePony key transfer.")),
        Some(TRANSFER_FORMAT) => Ok(bundle_of(&entries)),
        Some(f) if f.starts_with(BACKUP_PREFIX) => Err(bad(
            "This is a full backup, not a key transfer. Use Restore from a backup.",
        )),
        Some(other) => Err(bad(format!(
            "This transfer was made by a newer AgePony ({other})."
        ))),
    }
}

/// What a backup holds.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Backup {
    /// Keys, recipients and signers.
    pub keys: Bundle,
    /// `notes.json`, or empty.
    pub notes_json: String,
    /// `settings.json`, or empty.
    pub settings_json: String,
    /// Written by a later version of the format than this one reads: it was
    /// read as far as it is understood.
    pub newer_format: bool,
}

/// A backup's tar.
///
/// # Errors
///
/// If an entry is too large for a tar entry.
pub fn pack_backup(backup: &Backup) -> Result<Vec<u8>> {
    let mut entries = vec![format_entry(BACKUP_FORMAT)];
    entries.extend(bundle_entries(&backup.keys));
    entries.push(tar::Entry {
        name: NOTES_FILE.to_owned(),
        data: backup.notes_json.as_bytes().to_vec(),
    });
    entries.push(tar::Entry {
        name: SETTINGS_FILE.to_owned(),
        data: backup.settings_json.as_bytes().to_vec(),
    });
    tar::create(&entries)
}

/// Read a backup's tar. Forgiving on purpose, since a backup has to open
/// years later on a newer or an older app: an unknown entry is ignored, a
/// missing one reads as empty, and a later format version is read as far as
/// it is understood.
///
/// # Errors
///
/// [`CoreError::Portability`] if it is not a backup at all, or is a key
/// transfer.
pub fn unpack_backup(tarball: &[u8]) -> Result<Backup> {
    let not_a_backup = || bad("This isn't an AgePony backup.");
    let entries = tar::extract(tarball).map_err(|_| not_a_backup())?;
    if entries.len() > MAX_ENTRIES + 8 {
        return Err(bad("The backup has too many entries."));
    }
    let format = format_line(&entries).ok_or_else(not_a_backup)?;
    if format == TRANSFER_FORMAT {
        return Err(bad("This is a key transfer, not a backup."));
    }
    let digits: String = format
        .strip_prefix(BACKUP_PREFIX)
        .ok_or_else(not_a_backup)?
        .chars()
        .take_while(char::is_ascii_digit)
        .collect();
    let version: u32 = digits.parse().map_err(|_| not_a_backup())?;
    if version < 1 {
        return Err(not_a_backup());
    }
    Ok(Backup {
        keys: bundle_of(&entries),
        notes_json: text_of(&entries, NOTES_FILE),
        settings_json: text_of(&entries, SETTINGS_FILE),
        newer_format: version > BACKUP_VERSION,
    })
}

// ------------------------------------------------------------------ codes ---

/// The first 60 bits of `digest` as 12 Crockford base32 characters,
/// `XXXX-XXXX-XXXX`.
fn code60(digest: &[u8]) -> String {
    const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
    let mut acc = 0_u64;
    for &b in digest.iter().take(8) {
        acc = (acc << 8) | u64::from(b);
    }
    let mut out = String::with_capacity(14);
    for i in 0..12_u32 {
        if i > 0 && i % 4 == 0 {
            out.push('-');
        }
        let index = ((acc >> (64 - 5 * (i + 1))) & 31) as usize;
        out.push(char::from(ALPHABET.get(index).copied().unwrap_or(b'0')));
    }
    out
}

/// The code both screens show so the sender can confirm it has the right
/// receiver: 60 bits of SHA-256 over the receiver's one-time recipient.
#[must_use]
pub fn confirmation_code(recipient: &str) -> String {
    code60(&Sha256::digest(recipient.trim().to_lowercase().as_bytes()))
}

/// The code over the exact sealed transfer, compared by the two people before
/// the receiver imports anything. Anyone who photographs the receive code can
/// seal a bundle of their own to it; this code is what tells the real transfer
/// from that one. An armored transfer is de-armored first, so every route
/// gives the same code for the same transfer.
#[must_use]
pub fn transfer_code(sealed: &[u8]) -> String {
    const DOMAIN: &[u8] = b"agepony.com/transfer-code v1";
    let binary = dearmor(sealed).unwrap_or_else(|| sealed.to_vec());
    let mut h = Sha256::new();
    h.update(DOMAIN);
    h.update([0_u8]);
    h.update(&binary);
    code60(&h.finalize())
}

/// A sealed transfer as text, for the paste route. It is the same file, so it
/// has the same [`transfer_code`].
///
/// # Errors
///
/// Only if the armor writer fails.
pub fn armor(sealed: &[u8]) -> Result<String> {
    use std::io::Write as _;
    let mut w = age::armor::ArmoredWriter::wrap_output(Vec::new(), age::armor::Format::AsciiArmor)
        .map_err(|e| bad(e.to_string()))?;
    w.write_all(sealed).map_err(|e| bad(e.to_string()))?;
    let out = w.finish().map_err(|e| bad(e.to_string()))?;
    String::from_utf8(out).map_err(|_| bad("armor was not text"))
}

/// The binary age file inside an armored one, or `None` if `bytes` is not
/// armored or does not decode.
fn dearmor(bytes: &[u8]) -> Option<Vec<u8>> {
    use std::io::Read as _;
    let head = String::from_utf8_lossy(bytes.get(..bytes.len().min(64))?);
    if !head
        .trim_start()
        .starts_with("-----BEGIN AGE ENCRYPTED FILE-----")
    {
        return None;
    }
    let start = bytes.iter().position(|&b| b == b'-')?;
    let mut out = Vec::new();
    age::armor::ArmoredReader::new(bytes.get(start..)?)
        .read_to_end(&mut out)
        .ok()?;
    Some(out)
}

// ------------------------------------------------------------ conversions ---

fn b64d(s: &str) -> Option<Vec<u8>> {
    B64.decode(s.trim()).ok()
}

/// The record for an age secret key line (`AGE-SECRET-KEY-1…` or
/// `AGE-SECRET-KEY-PQ-1…`).
///
/// # Errors
///
/// [`CoreError::InvalidIdentity`] if the line is not a key this app reads.
pub fn identity_record(
    name: &str,
    secret_line: &str,
    created_ms: i64,
) -> Result<records::Identity> {
    let (hrp, secret) = crate::pq::bech32::decode(secret_line.trim())
        .map(|(h, d)| (h, Zeroizing::new(d)))
        .map_err(|_| CoreError::InvalidIdentity)?;
    let (kind, public) = match hrp.as_str() {
        "age-secret-key-" => {
            let key: [u8; 32] = secret
                .as_slice()
                .try_into()
                .map_err(|_| CoreError::InvalidIdentity)?;
            let key = Zeroizing::new(key);
            let public = x25519_dalek::x25519(*key, x25519_dalek::X25519_BASEPOINT_BYTES);
            ("x25519", public.to_vec())
        }
        "age-secret-key-pq-" => {
            let id = crate::pq::Identity::from_seed(&secret)?;
            ("mlkem768x25519", id.to_public()?.public_key().to_vec())
        }
        _ => return Err(CoreError::InvalidIdentity),
    };
    Ok(records::Identity {
        id: new_id(),
        name: name.trim().to_owned(),
        kind: kind.to_owned(),
        public_key_b64: B64.encode(public),
        private_key_b64: B64.encode(secret.as_slice()),
        ssh_comment: None,
        keystore_alias: None,
        created_at: created_ms,
        pin_policy: None,
    })
}

/// What an identity record turns into on Desktop.
pub enum Imported {
    /// An age identity: its recipient and secret key line.
    Age {
        /// `age1…` or `age1pq1…`.
        recipient: String,
        /// `AGE-SECRET-KEY-…`.
        secret: Zeroizing<String>,
    },
    /// An SSH key, as OpenSSH private-key text (unencrypted).
    Ssh {
        /// The PEM text.
        openssh: Zeroizing<String>,
    },
    /// A key type Desktop does not hold (a YubiKey, a security key, a key
    /// bound to a phone's hardware), named for the summary.
    Unsupported(String),
}

/// Turn an identity record into what Desktop stores, checking on the way that
/// its public key really is the one its private key gives. A record that
/// claims one key and carries another is refused, as on the phones.
///
/// # Errors
///
/// [`CoreError::Portability`] for a record that is malformed or inconsistent.
pub fn import_identity(record: &records::Identity) -> Result<Imported> {
    let damaged = || {
        bad(format!(
            "The key \"{}\" in this file is damaged.",
            record.name
        ))
    };
    let public = b64d(&record.public_key_b64).ok_or_else(damaged)?;
    let private = Zeroizing::new(b64d(&record.private_key_b64).ok_or_else(damaged)?);
    match record.kind.as_str() {
        "x25519" => {
            let key: [u8; 32] = private.as_slice().try_into().map_err(|_| damaged())?;
            let key = Zeroizing::new(key);
            let derived = x25519_dalek::x25519(*key, x25519_dalek::X25519_BASEPOINT_BYTES);
            if derived.as_slice() != public.as_slice() {
                return Err(damaged());
            }
            Ok(Imported::Age {
                recipient: crate::pq::bech32::encode("age", &public)?,
                secret: Zeroizing::new(
                    crate::pq::bech32::encode("age-secret-key-", &private)?.to_uppercase(),
                ),
            })
        }
        "mlkem768x25519" => {
            let id = crate::pq::Identity::from_seed(&private).map_err(|_| damaged())?;
            let recipient = id.to_public()?;
            if recipient.public_key().as_slice() != public.as_slice() {
                return Err(damaged());
            }
            Ok(Imported::Age {
                recipient: recipient.to_string(),
                secret: id.to_bech32()?,
            })
        }
        "sshEd25519" => {
            use ssh_key::private::{Ed25519Keypair, KeypairData};
            let seed: [u8; 32] = private.as_slice().try_into().map_err(|_| damaged())?;
            let pair = Ed25519Keypair::from_seed(&seed);
            if pair.public.0.as_slice() != public.as_slice() {
                return Err(damaged());
            }
            let comment = record.ssh_comment.clone().unwrap_or_default();
            let key = ssh_key::PrivateKey::new(KeypairData::Ed25519(pair), comment)
                .map_err(|_| damaged())?;
            let text = key
                .to_openssh(ssh_key::LineEnding::LF)
                .map_err(|_| damaged())?;
            Ok(Imported::Ssh {
                openssh: Zeroizing::new(text.to_string()),
            })
        }
        "sshRSA" => {
            let pem = String::from_utf8(private.to_vec()).map_err(|_| damaged())?;
            let line = String::from_utf8(public).map_err(|_| damaged())?;
            let key = ssh_key::PrivateKey::from_openssh(&pem).map_err(|_| damaged())?;
            let stated = ssh_key::PublicKey::from_openssh(line.trim()).map_err(|_| damaged())?;
            if key.public_key().key_data() != stated.key_data() {
                return Err(damaged());
            }
            Ok(Imported::Ssh {
                openssh: Zeroizing::new(pem),
            })
        }
        other => Ok(Imported::Unsupported(other.to_owned())),
    }
}

/// The identity record for an unencrypted OpenSSH private key, and its PEM in
/// the normalized form that goes in `ssh/`. `None` for a key type the phones
/// have no record for (the post-quantum signing key), which then travels in
/// `ssh/` alone.
///
/// # Errors
///
/// [`CoreError::InvalidIdentity`] if the text is not an unencrypted OpenSSH
/// private key.
pub fn ssh_identity_record(
    name: &str,
    openssh: &str,
    created_ms: i64,
) -> Result<Option<records::Identity>> {
    use ssh_key::private::KeypairData;
    if crate::signing::mldsa::is_mldsa_private(openssh) {
        return Ok(None);
    }
    let key = ssh_key::PrivateKey::from_openssh(openssh).map_err(|_| CoreError::InvalidIdentity)?;
    let comment = Some(key.comment().to_owned()).filter(|c| !c.is_empty());
    let (kind, public, private): (&str, Vec<u8>, Zeroizing<Vec<u8>>) = match key.key_data() {
        KeypairData::Ed25519(pair) => (
            "sshEd25519",
            pair.public.0.to_vec(),
            Zeroizing::new(pair.private.to_bytes().to_vec()),
        ),
        KeypairData::Rsa(_) => {
            let line = key
                .public_key()
                .to_openssh()
                .map_err(|_| CoreError::InvalidIdentity)?;
            let pem = key
                .to_openssh(ssh_key::LineEnding::LF)
                .map_err(|_| CoreError::InvalidIdentity)?;
            (
                "sshRSA",
                line.into_bytes(),
                Zeroizing::new(pem.as_bytes().to_vec()),
            )
        }
        _ => return Ok(None),
    };
    Ok(Some(records::Identity {
        id: new_id(),
        name: name.trim().to_owned(),
        kind: kind.to_owned(),
        public_key_b64: B64.encode(public),
        private_key_b64: B64.encode(private.as_slice()),
        ssh_comment: comment,
        keystore_alias: None,
        created_at: created_ms,
        pin_policy: None,
    }))
}

/// The record for a recipient string from Desktop's book, or `None` for a
/// form the phones have no record for.
#[must_use]
pub fn recipient_record(
    name: &str,
    recipient: &str,
    created_ms: i64,
) -> Option<records::Recipient> {
    let s = recipient.trim();
    let lower = s.to_lowercase();
    let (kind, public, comment, source): (&str, Vec<u8>, Option<String>, &str) =
        if lower.starts_with("ssh-ed25519 ") {
            let key = ssh_key::PublicKey::from_openssh(s).ok()?;
            let raw = key.key_data().ed25519()?.0.to_vec();
            let comment = Some(key.comment().to_owned()).filter(|c| !c.is_empty());
            ("sshEd25519", raw, comment, "pasteSSH")
        } else if lower.starts_with("ssh-rsa ") {
            let key = ssh_key::PublicKey::from_openssh(s).ok()?;
            let comment = Some(key.comment().to_owned()).filter(|c| !c.is_empty());
            ("sshRSA", s.as_bytes().to_vec(), comment, "pasteSSH")
        } else {
            let (hrp, data) = crate::pq::bech32::decode(s).ok()?;
            let kind = match hrp.as_str() {
                "age" if data.len() == 32 => "x25519",
                "age1pq" => "mlkem768x25519",
                "age1yubikey" => "yubikeyP256",
                "age1tag" => "tag",
                "age1tagpq" => "tagPQ",
                _ => return None,
            };
            (kind, data, None, "pasteAge")
        };
    Some(records::Recipient {
        id: new_id(),
        name: name.trim().to_owned(),
        kind: kind.to_owned(),
        public_key_b64: B64.encode(public),
        ssh_comment: comment,
        source: source.to_owned(),
        source_metadata: None,
        created_at: created_ms,
    })
}

/// The recipient string for a record, as Desktop's book stores it, or `None`
/// for a type Desktop cannot encrypt to or a record that does not decode.
#[must_use]
pub fn recipient_string(record: &records::Recipient) -> Option<String> {
    let data = b64d(&record.public_key_b64)?;
    let s = match record.kind.as_str() {
        "x25519" if data.len() == 32 => crate::pq::bech32::encode("age", &data).ok()?,
        "mlkem768x25519" => crate::pq::bech32::encode("age1pq", &data).ok()?,
        "yubikeyP256" => crate::pq::bech32::encode("age1yubikey", &data).ok()?,
        "tag" => crate::pq::bech32::encode("age1tag", &data).ok()?,
        "tagPQ" => crate::pq::bech32::encode("age1tagpq", &data).ok()?,
        "sshEd25519" => {
            let raw: [u8; 32] = data.as_slice().try_into().ok()?;
            let key = ssh_key::PublicKey::new(
                ssh_key::public::KeyData::Ed25519(ssh_key::public::Ed25519PublicKey(raw)),
                record.ssh_comment.clone().unwrap_or_default(),
            );
            key.to_openssh().ok()?
        }
        "sshRSA" => String::from_utf8(data).ok()?.trim().to_owned(),
        _ => return None,
    };
    // Only what Desktop can actually encrypt to goes in the book.
    crate::recipient::parse(&s).ok().map(|_| s)
}

fn new_id() -> String {
    let mut b = [0_u8; 16];
    // An id only has to be unique inside one file; if the OS has no
    // randomness to give, zeros still make a readable file.
    let _ = getrandom::fill(&mut b);
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// `agepony.json` for these records.
///
/// # Errors
///
/// Only if serialization fails.
pub fn metadata_json(
    identities: Vec<records::Identity>,
    recipients: Vec<records::Recipient>,
    signers: Vec<records::Signer>,
) -> Result<String> {
    serde_json::to_string(&records::Metadata {
        format: TRANSFER_FORMAT.to_owned(),
        app: APP_NAME.to_owned(),
        identities,
        recipients,
        signers,
    })
    .map_err(|e| bad(e.to_string()))
}

/// What a bundle holds, read the way the phones read it: `agepony.json` when
/// it parses, each record on its own so one bad record does not lose the
/// rest; otherwise the identity file and the `ssh/` keys.
#[derive(Debug, Default)]
pub struct Incoming {
    /// Identity records (from `agepony.json`, or made from `identities.txt`).
    pub identities: Vec<records::Identity>,
    /// OpenSSH keys from `ssh/` that no identity record covers: name, PEM.
    pub ssh_keys: Vec<(String, Zeroizing<String>)>,
    /// Recipients.
    pub recipients: Vec<records::Recipient>,
    /// Signers.
    pub signers: Vec<records::Signer>,
    /// Which app wrote the bundle, when it says.
    pub app: Option<String>,
}

/// Read a bundle.
#[must_use]
pub fn read_bundle(bundle: &Bundle) -> Incoming {
    let mut out = Incoming::default();
    let root: Option<serde_json::Value> = serde_json::from_str(&bundle.metadata_json).ok();
    let from_metadata = root.as_ref().and_then(serde_json::Value::as_object);
    if let Some(root) = from_metadata {
        fn each<T: serde::de::DeserializeOwned>(
            root: &serde_json::Map<String, serde_json::Value>,
            key: &str,
        ) -> Vec<T> {
            root.get(key)
                .and_then(serde_json::Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(|v| serde_json::from_value(v.clone()).ok())
                        .collect()
                })
                .unwrap_or_default()
        }
        out.identities = each(root, "identities");
        out.recipients = each(root, "recipients");
        out.signers = each(root, "signers");
        out.app = root
            .get("app")
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned);
    } else {
        for (i, (name, secret)) in secret_keys(&bundle.identities_txt).into_iter().enumerate() {
            let name = name.unwrap_or_else(|| format!("Restored key {}", i + 1));
            if let Ok(record) = identity_record(&name, &secret, crate::clock::now_unix() * 1000) {
                out.identities.push(record);
            }
        }
    }
    // SSH keys in ssh/ that no record already carries: all of them when there
    // is no metadata, and otherwise the types the records cannot express.
    let covered: Vec<Vec<u8>> = out
        .identities
        .iter()
        .filter(|r| r.kind == "sshRSA")
        .filter_map(|r| b64d(&r.private_key_b64))
        .collect();
    for (name, pem) in &bundle.ssh_keys {
        let is_ed25519 =
            ssh_key::PrivateKey::from_openssh(pem).is_ok_and(|k| k.key_data().ed25519().is_some());
        let in_records = from_metadata.is_some()
            && (is_ed25519 || covered.iter().any(|p| p.as_slice() == pem.as_bytes()));
        if !in_records {
            out.ssh_keys
                .push((name.clone(), Zeroizing::new(pem.clone())));
        }
    }
    out
}

/// The notes in a `notes.json`: records that parse, have an id, and whose
/// body is an age file. A repeated id (in any letter case) is kept once.
#[must_use]
pub fn read_notes(notes_json: &str) -> Vec<records::Note> {
    let Ok(root) = serde_json::from_str::<serde_json::Value>(notes_json) else {
        return Vec::new();
    };
    let mut seen = std::collections::HashSet::new();
    root.get("notes")
        .and_then(serde_json::Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(|v| serde_json::from_value::<records::Note>(v.clone()).ok())
                .filter(|n| !n.id.trim().is_empty() && looks_like_age_file(&n.body_ciphertext_b64))
                .filter(|n| seen.insert(n.id.to_lowercase()))
                .collect()
        })
        .unwrap_or_default()
}

fn looks_like_age_file(body_b64: &str) -> bool {
    b64d(body_b64).is_some_and(|b| {
        let head = String::from_utf8_lossy(b.get(..b.len().min(64)).unwrap_or_default())
            .trim_start()
            .to_owned();
        head.starts_with("age-encryption.org/v1")
            || head.starts_with("-----BEGIN AGE ENCRYPTED FILE-----")
    })
}

/// `notes.json` for these notes.
///
/// # Errors
///
/// Only if serialization fails.
pub fn notes_json(notes: &[records::Note]) -> Result<String> {
    serde_json::to_string(&serde_json::json!({ "notes": notes })).map_err(|e| bad(e.to_string()))
}

/// The settings a `settings.json` carries that Desktop has a setting for,
/// read field by field: a field of the wrong type is skipped, not fatal.
#[must_use]
pub fn read_settings(settings_json: &str) -> records::Settings {
    let Ok(serde_json::Value::Object(root)) = serde_json::from_str(settings_json) else {
        return records::Settings::default();
    };
    records::Settings {
        language: root
            .get("language")
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned),
        auto_lock_seconds: root
            .get("autoLockSeconds")
            .and_then(serde_json::Value::as_i64),
        armor: root.get("armor").and_then(serde_json::Value::as_bool),
        hide_file_name: root
            .get("hideFileName")
            .and_then(serde_json::Value::as_bool),
    }
}

/// `settings.json` for these settings: only the fields that are set.
///
/// # Errors
///
/// Only if serialization fails.
pub fn settings_json(settings: &records::Settings) -> Result<String> {
    serde_json::to_string(settings).map_err(|e| bad(e.to_string()))
}

// ------------------------------------------------------------------ files ---

/// The name a backup made today is saved under.
#[must_use]
pub fn backup_file_name() -> String {
    let date = crate::clock::now_rfc3339();
    format!("AgePony-backup-{}.age", date.get(..10).unwrap_or("today"))
}

/// Seal a backup: a binary age file under `passphrase`, at AgePony's usual
/// work factor, so `age -d` opens it without AgePony.
///
/// # Errors
///
/// If the passphrase is empty or encryption fails.
pub fn seal_backup(backup: &Backup, passphrase: age::secrecy::SecretString) -> Result<Vec<u8>> {
    let tarball = Zeroizing::new(pack_backup(backup)?);
    crate::encrypt::encrypt_bytes(&tarball, crate::encrypt::To::Passphrase(passphrase), false)
}

/// Open a backup file (binary or armored) with its passphrase.
///
/// # Errors
///
/// A wrong passphrase, a file over [`MAX_BYTES`], or one that is not a backup.
pub fn open_backup(file: &[u8], passphrase: age::secrecy::SecretString) -> Result<Backup> {
    if file.len() > MAX_BYTES {
        return Err(bad("That file is too large to be an AgePony backup."));
    }
    let tarball =
        crate::decrypt::decrypt_bytes(file, crate::decrypt::With::Passphrase(passphrase))?;
    unpack_backup(&tarball)
}

/// Seal a key transfer to the receiving device's one-time recipient
/// (`age1pq1…` preferred, `age1…` accepted). Binary age output.
///
/// # Errors
///
/// If `recipient` is not an age recipient, or encryption fails.
pub fn seal_transfer(bundle: &Bundle, recipient: &str) -> Result<Vec<u8>> {
    // The receive code carries the recipient upper-cased (QR alphanumeric
    // mode), and Bech32 takes either case.
    let lowered = recipient.trim().to_lowercase();
    if !lowered.starts_with("age1") {
        return Err(bad("That isn't a receive code from AgePony."));
    }
    let parsed = crate::recipient::parse(&lowered)
        .map_err(|_| bad("That isn't a receive code from AgePony."))?;
    let tarball = Zeroizing::new(pack_transfer(bundle)?);
    crate::encrypt::encrypt_bytes(
        &tarball,
        crate::encrypt::To::Recipients(std::slice::from_ref(&parsed)),
        false,
    )
}

/// Open a key transfer (binary or armored) with the receiving side's one-time
/// identity.
///
/// # Errors
///
/// A transfer made for another receive session, one over [`MAX_BYTES`], or a
/// file that is not a transfer.
pub fn open_transfer(sealed: &[u8], one_time: &crate::pq::Identity) -> Result<Bundle> {
    if sealed.len() > MAX_BYTES {
        return Err(bad("That file is too large to be a key transfer."));
    }
    let identity: Vec<Box<dyn age::Identity + Send + Sync>> = vec![Box::new(
        crate::pq::Identity::from_bech32(&one_time.to_bech32()?)?,
    )];
    let tarball = crate::decrypt::decrypt_bytes(
        sealed,
        crate::decrypt::With::Identities(&identity),
    )
    .map_err(|e| match e {
        CoreError::Decrypt(_) | CoreError::NoIdentities => bad(
            "This transfer was made for a different receive session. Start again on both devices.",
        ),
        other => other,
    })?;
    unpack_transfer(&tarball)
}

/// A paper backup's protected form: the identity file as an armored age file
/// under a passphrase, so the printed text and its QR code are an ordinary age
/// file (`age -d` restores it).
///
/// # Errors
///
/// If the passphrase is empty or encryption fails.
pub fn seal_paper(identity_file: &str, passphrase: age::secrecy::SecretString) -> Result<String> {
    let armored = crate::encrypt::encrypt_bytes(
        identity_file.as_bytes(),
        crate::encrypt::To::Passphrase(passphrase),
        true,
    )?;
    String::from_utf8(armored).map_err(|_| bad("armor was not text"))
}

/// Whether scanned or pasted text is a protected paper backup, not a bare
/// identity file.
#[must_use]
pub fn paper_is_sealed(text: &str) -> bool {
    text.contains("-----BEGIN AGE ENCRYPTED FILE-----")
}

/// Recover the identity file from a protected paper backup.
///
/// # Errors
///
/// A wrong passphrase, or text that is damaged or incomplete.
pub fn open_paper(text: &str, passphrase: age::secrecy::SecretString) -> Result<Zeroizing<String>> {
    let start = text
        .find("-----BEGIN AGE ENCRYPTED FILE-----")
        .ok_or_else(|| bad("This isn't a passphrase-protected AgePony backup."))?;
    let armored = text.get(start..).unwrap_or_default();
    let plain = crate::decrypt::decrypt_bytes(
        armored.as_bytes(),
        crate::decrypt::With::Passphrase(passphrase),
    )?;
    String::from_utf8(plain.to_vec())
        .map(Zeroizing::new)
        .map_err(|_| bad("The backup text is damaged or incomplete."))
}
