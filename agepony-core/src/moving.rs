//! Gathering what Desktop holds into a transfer or a backup, and merging one
//! back in ([`crate::portability`] is the formats; this is the stores).
//!
//! The rules, the same as on the phones:
//!
//! - Nothing already here is replaced. A key, recipient, signer or note that
//!   is already held is skipped; a name that is taken gets a number.
//! - An imported identity never becomes the active one unless there was none.
//! - Every identity record is checked before it is stored: its public key has
//!   to be the one its private key gives.
//! - A key that only exists inside a device (a phone's hardware key, a
//!   YubiKey, a security key) is listed, not imported: Desktop 3.0.0 cannot
//!   use one.

use crate::book::Book;
use crate::error::Result;
use crate::notes::Notes;
use crate::portability::{self as p, Imported, records};
use crate::signing::signers::Signers;
use crate::signing::store::SigningStore;
use crate::store::Store;
use age::secrecy::SecretString;
use zeroize::Zeroizing;

/// Everything a backup or a transfer reads from and writes to.
pub struct Vault<'a> {
    /// Age identities.
    pub store: &'a mut Store,
    /// SSH signing keys.
    pub signing: &'a mut SigningStore,
    /// Saved recipients.
    pub book: &'a mut Book,
    /// Trusted signers.
    pub signers: &'a mut Signers,
    /// Notes, when they are unlocked.
    pub notes: Option<&'a mut Notes>,
}

/// What was gathered, and what could not be.
#[derive(Debug, Default)]
pub struct Collected {
    /// The keys, recipients and signers.
    pub bundle: p::Bundle,
    /// Identities and signing keys included.
    pub keys: usize,
    /// Recipients included.
    pub recipients: usize,
    /// Signers included.
    pub signers: usize,
    /// Keys left out because they are protected by their own passphrase and
    /// the one given did not open them (or none was given), by name.
    pub locked: Vec<String>,
}

/// Gather the keys, recipients and trusted signers.
///
/// A key protected by its own passphrase can only leave if that passphrase is
/// known: `unlock` is tried on each, and the ones it does not open are named
/// in [`Collected::locked`] and left out.
///
/// # Errors
///
/// Only if the metadata cannot be serialized.
pub fn collect(vault: &Vault<'_>, unlock: Option<&SecretString>) -> Result<Collected> {
    collect_parts(vault, unlock, true, true)
}

/// [`collect`], with the saved recipients and the trusted signers each left
/// out on request: a key transfer lets the sender choose.
///
/// # Errors
///
/// Only if the metadata cannot be serialized.
pub fn collect_parts(
    vault: &Vault<'_>,
    unlock: Option<&SecretString>,
    with_recipients: bool,
    with_signers: bool,
) -> Result<Collected> {
    let mut out = Collected::default();
    let mut identities = Vec::new();
    let mut lines = Vec::new();

    // Oldest first: the stores list newest first, so this is the order that
    // puts them back the same way round on the other side.
    for entry in vault.store.entries().iter().rev() {
        let pass = if entry.encrypted { unlock } else { None };
        let Ok(secret) = vault.store.secret_line(&entry.id, pass) else {
            out.locked.push(entry.label.clone());
            continue;
        };
        let created = p::millis_of(&entry.created);
        let Ok(record) = p::identity_record(&entry.label, &secret, created) else {
            out.locked.push(entry.label.clone());
            continue;
        };
        identities.push(record);
        lines.push(p::IdentityLine {
            name: entry.label.clone(),
            public_key: entry.recipient.clone(),
            secret_key: secret,
            created: Some(entry.created.clone()),
        });
    }

    for entry in vault.signing.entries().iter().rev() {
        let pass = if entry.encrypted { unlock } else { None };
        let Ok(openssh) = vault.signing.openssh_text(&entry.id, pass) else {
            out.locked.push(entry.label.clone());
            continue;
        };
        // Every signing key goes in ssh/, so Desktop gets all of them back.
        // The ones the phones have a record for also go in agepony.json.
        if let Ok(Some(record)) =
            p::ssh_identity_record(&entry.label, &openssh, p::millis_of(&entry.created))
        {
            identities.push(record);
        }
        out.bundle
            .ssh_keys
            .push((entry.label.clone(), openssh.to_string()));
        out.keys += 1;
    }
    out.keys += lines.len();
    out.bundle.identities_txt = p::identity_file(&lines, true).to_string();

    let recipients: Vec<records::Recipient> = vault
        .book
        .entries
        .iter()
        .filter(|_| with_recipients)
        .filter_map(|e| {
            let created = e.added.as_deref().map_or(0, p::millis_of);
            let mut record = p::recipient_record(&e.name, &e.recipient, created)?;
            if e.is_own() {
                record.source = "derivedFromIdentity".to_owned();
            }
            Some(record)
        })
        .collect();
    out.recipients = recipients.len();

    let signers: Vec<records::Signer> = vault
        .signers
        .all()
        .iter()
        .filter(|_| with_signers)
        .map(|s| records::Signer {
            id: s.id.clone(),
            name: s.name.clone(),
            key_type: s.key_type.clone(),
            public_key_wire_b64: s.public_wire_b64.clone(),
            comment: s.comment.clone(),
            source: serde_json::to_value(s.source)
                .ok()
                .and_then(|v| v.as_str().map(str::to_owned))
                .unwrap_or_else(|| "pasteKey".to_owned()),
            created_at: p::millis_of(&s.created),
            options: s.options.clone(),
        })
        .collect();
    out.signers = signers.len();

    out.bundle.metadata_json = p::metadata_json(identities, recipients, signers)?;
    Ok(out)
}

/// The age identities as an identity file for a paper backup: no SSH keys,
/// and no `# public key:` comments, so the text fits a QR code. Returns the
/// text, how many keys it holds, and the names of the protected keys that
/// `unlock` did not open.
#[must_use]
pub fn paper_text(
    store: &Store,
    unlock: Option<&SecretString>,
) -> (Zeroizing<String>, usize, Vec<String>) {
    let mut lines = Vec::new();
    let mut locked = Vec::new();
    for entry in store.entries().iter().rev() {
        let pass = if entry.encrypted { unlock } else { None };
        match store.secret_line(&entry.id, pass) {
            Ok(secret) => lines.push(p::IdentityLine {
                name: entry.label.clone(),
                public_key: entry.recipient.clone(),
                secret_key: secret,
                created: None,
            }),
            Err(_) => locked.push(entry.label.clone()),
        }
    }
    (p::identity_file(&lines, false), lines.len(), locked)
}

/// What an identity file (a paper backup's text, typed or scanned) holds, in
/// the form [`preview`] and [`merge`] take.
#[must_use]
pub fn read_identity_file(text: &str) -> p::Incoming {
    p::read_bundle(&p::Bundle {
        identities_txt: text.to_owned(),
        ssh_keys: Vec::new(),
        metadata_json: String::new(),
    })
}

/// Gather a full backup: [`collect`], plus the notes (each still under its
/// own passphrase) and the settings that are safe to carry.
///
/// # Errors
///
/// I/O reading a note, or serialization.
pub fn collect_backup(
    vault: &mut Vault<'_>,
    unlock: Option<&SecretString>,
    settings: &records::Settings,
) -> Result<(p::Backup, Collected, usize)> {
    let mut collected = collect(vault, unlock)?;
    let notes = match vault.notes.as_deref_mut() {
        Some(notes) => notes.export_records()?,
        None => Vec::new(),
    };
    let backup = p::Backup {
        keys: std::mem::take(&mut collected.bundle),
        notes_json: p::notes_json(&notes)?,
        settings_json: p::settings_json(settings)?,
        newer_format: false,
    };
    Ok((backup, collected, notes.len()))
}

/// One line of what a file holds, shown before anything is imported.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Item {
    /// The name in the file.
    pub name: String,
    /// The kind, in English words. The ones this file writes are in the
    /// screens' catalog, so they can be looked up there.
    pub kind: String,
    /// A trusted signer that comes with restrictions (`allowed_signers`
    /// options).
    pub restricted: bool,
    /// What importing would do with it.
    pub state: ItemState,
}

/// What an import would do with one item.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ItemState {
    /// It would be added.
    New,
    /// It is already here and would be skipped.
    Held,
    /// Desktop cannot hold this kind of key.
    Unsupported,
    /// Its record is damaged or inconsistent and would be refused.
    Damaged,
}

/// What a bundle (and a backup's notes) holds, against what is already here.
#[derive(Debug, Default)]
pub struct Preview {
    /// Identities and signing keys.
    pub keys: Vec<Item>,
    /// Recipients.
    pub recipients: Vec<Item>,
    /// Trusted signers.
    pub signers: Vec<Item>,
    /// Notes.
    pub notes: Vec<Item>,
}

impl Preview {
    /// How many items would be added.
    #[must_use]
    pub fn new_count(&self) -> usize {
        [&self.keys, &self.recipients, &self.signers, &self.notes]
            .into_iter()
            .flatten()
            .filter(|i| i.state == ItemState::New)
            .count()
    }
}

/// Marks a phrase the screens show, so the catalog test finds it here (the
/// screens look these up; this crate itself stays English).
const fn k(phrase: &'static str) -> &'static str {
    phrase
}

fn kind_words(kind: &str) -> &'static str {
    match kind {
        "x25519" => k("age key"),
        "mlkem768x25519" => k("post-quantum age key"),
        "sshEd25519" => k("SSH key (Ed25519)"),
        "sshRSA" => k("SSH key (RSA)"),
        "yubikeyPiv" => k("YubiKey"),
        "fido2Hmac" | "skEd25519" | "skEcdsaP256" => k("security key"),
        "hardwareKey" | "hardwareTag" | "hardwareTagPQ" => k("hardware key of another device"),
        "yubikeyP256" => k("YubiKey recipient"),
        "tag" => k("hardware key recipient"),
        "tagPQ" => k("post-quantum hardware key recipient"),
        _ => k("key of a kind this version does not know"),
    }
}

fn ssh_fingerprint(openssh: &str) -> Option<String> {
    if crate::signing::mldsa::is_mldsa_private(openssh) {
        // The post-quantum signing key is a seed block, not an ssh-key type.
        return crate::signing::mldsa::describe(openssh)
            .ok()
            .map(|g| g.fingerprint);
    }
    ssh_key::PrivateKey::from_openssh(openssh).ok().map(|k| {
        k.public_key()
            .fingerprint(ssh_key::HashAlg::Sha256)
            .to_string()
    })
}

fn signing_known(signing: &SigningStore, openssh: &str) -> bool {
    ssh_fingerprint(openssh).is_some_and(|fp| signing.entries().iter().any(|e| e.fingerprint == fp))
}

fn book_knows(book: &Book, recipient: &str) -> bool {
    book.entries.iter().any(|e| e.recipient == recipient)
        || book
            .trashed()
            .iter()
            .any(|t| t.entry.recipient == recipient)
}

fn signer_wire(record: &records::Signer) -> Option<Vec<u8>> {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD
        .decode(record.public_key_wire_b64.trim())
        .ok()
}

fn key_state(vault: &Vault<'_>, record: &records::Identity) -> ItemState {
    match p::import_identity(record) {
        Err(_) => ItemState::Damaged,
        Ok(Imported::Unsupported(_)) => ItemState::Unsupported,
        Ok(Imported::Age { recipient, .. }) if vault.store.knows(&recipient) => ItemState::Held,
        Ok(Imported::Ssh { openssh }) if signing_known(vault.signing, &openssh) => ItemState::Held,
        Ok(_) => ItemState::New,
    }
}

/// What importing `incoming` (and `notes`) would do. Reads only.
#[must_use]
pub fn preview(vault: &Vault<'_>, incoming: &p::Incoming, notes: &[records::Note]) -> Preview {
    let mut out = Preview::default();
    for record in &incoming.identities {
        out.keys.push(Item {
            name: record.name.clone(),
            kind: kind_words(&record.kind).to_owned(),
            restricted: false,
            state: key_state(vault, record),
        });
    }
    for (name, pem) in &incoming.ssh_keys {
        let state = if ssh_fingerprint(pem).is_none() {
            ItemState::Damaged
        } else if signing_known(vault.signing, pem) {
            ItemState::Held
        } else {
            ItemState::New
        };
        out.keys.push(Item {
            name: name.clone(),
            kind: k("SSH key").to_owned(),
            restricted: false,
            state,
        });
    }
    for record in &incoming.recipients {
        let state = match p::recipient_string(record) {
            None => ItemState::Unsupported,
            Some(s) if book_knows(vault.book, &s) => ItemState::Held,
            Some(_) => ItemState::New,
        };
        out.recipients.push(Item {
            name: record.name.clone(),
            kind: kind_words(&record.kind).to_owned(),
            restricted: false,
            state,
        });
    }
    for record in &incoming.signers {
        let state = match signer_wire(record) {
            None => ItemState::Damaged,
            Some(w) if vault.signers.matching(&w).is_some() => ItemState::Held,
            Some(_) => ItemState::New,
        };
        out.signers.push(Item {
            name: record.name.clone(),
            kind: record.key_type.clone(),
            restricted: record
                .options
                .as_deref()
                .is_some_and(|o| !o.trim().is_empty()),
            state,
        });
    }
    for note in notes {
        let held = vault.notes.as_deref().is_some_and(|n| n.holds(&note.id));
        out.notes.push(Item {
            name: note.title.clone(),
            kind: k("note").to_owned(),
            restricted: false,
            state: if held {
                ItemState::Held
            } else {
                ItemState::New
            },
        });
    }
    out
}

/// What an import did.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Summary {
    /// Age identities added.
    pub identities: usize,
    /// SSH signing keys added.
    pub signing_keys: usize,
    /// Recipients added.
    pub recipients: usize,
    /// Trusted signers added.
    pub signers: usize,
    /// Notes added.
    pub notes: usize,
    /// Items skipped because they are already here.
    pub held: usize,
    /// Items left out because Desktop cannot hold them, or their record was
    /// damaged.
    pub left_out: Vec<LeftOut>,
    /// Notes left out because the notes are locked here.
    pub notes_locked: usize,
}

/// One item an import left out, and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeftOut {
    /// Its name in the file.
    pub name: String,
    /// Its kind in English words, where that is the reason (see
    /// [`Item::kind`]).
    pub kind: Option<&'static str>,
    /// Why, as a phrase in the screens' catalog.
    pub reason: &'static str,
}

impl LeftOut {
    fn new(name: &str, reason: &'static str) -> Self {
        Self {
            name: name.to_owned(),
            kind: None,
            reason,
        }
    }

    fn unusable(name: &str, kind: &str) -> Self {
        Self {
            name: name.to_owned(),
            kind: Some(kind_words(kind)),
            reason: k("not usable on a computer yet"),
        }
    }
}

/// A name that is not taken: `name`, `name (2)`, `name (3)`.
fn free_name(name: &str, taken: impl Fn(&str) -> bool) -> String {
    let base = if name.trim().is_empty() {
        "Imported"
    } else {
        name.trim()
    };
    if !taken(base) {
        return base.to_owned();
    }
    let mut n = 2;
    loop {
        let candidate = format!("{base} ({n})");
        if !taken(&candidate) {
            return candidate;
        }
        n += 1;
    }
}

fn quoted(principal: &str) -> String {
    if principal.contains(char::is_whitespace) {
        format!("\"{}\"", principal.replace('"', ""))
    } else {
        principal.to_owned()
    }
}

/// Merge `incoming` and `notes` into the vault. `signer_ok` decides, signer
/// by signer, which trusted signers come in: a transfer has the user tick
/// each one, a backup of their own takes them all.
///
/// The caller saves the book and the signers afterwards; the stores that own
/// files save themselves.
///
/// # Errors
///
/// I/O writing a key or a note. What was added before the error stays.
pub fn merge(
    vault: &mut Vault<'_>,
    incoming: &p::Incoming,
    notes: &[records::Note],
    signer_ok: &dyn Fn(usize, &records::Signer) -> bool,
) -> Result<Summary> {
    let mut done = Summary::default();

    for record in &incoming.identities {
        match p::import_identity(record) {
            Err(_) => done.left_out.push(LeftOut::new(&record.name, k("damaged"))),
            Ok(Imported::Unsupported(kind)) => {
                done.left_out.push(LeftOut::unusable(&record.name, &kind));
            }
            Ok(Imported::Age { recipient, secret }) => {
                if vault.store.knows(&recipient) {
                    done.held += 1;
                    continue;
                }
                let label = free_name(&record.name, |n| {
                    vault.store.entries().iter().any(|e| e.label == n)
                });
                let entry = vault.store.add_secret(&label, &secret, None)?;
                // The identity's own entry in the book, as Generate makes it.
                let _ = vault
                    .book
                    .upsert_own(&entry.id, &entry.label, &entry.recipient);
                done.identities += 1;
            }
            Ok(Imported::Ssh { openssh }) => {
                add_signing_key(vault, &record.name, &openssh, &mut done)?;
            }
        }
    }
    for (name, pem) in &incoming.ssh_keys {
        add_signing_key(vault, name, pem, &mut done)?;
    }

    for record in &incoming.recipients {
        let Some(recipient) = p::recipient_string(record) else {
            done.left_out
                .push(LeftOut::unusable(&record.name, &record.kind));
            continue;
        };
        if book_knows(vault.book, &recipient) {
            done.held += 1;
            continue;
        }
        let name = free_name(&record.name, |n| {
            vault.book.entries.iter().any(|e| e.name == n)
        });
        match vault.book.add(&name, &recipient, None) {
            Ok(()) => done.recipients += 1,
            Err(_) => done.left_out.push(LeftOut::new(&record.name, k("damaged"))),
        }
    }

    for (i, record) in incoming.signers.iter().enumerate() {
        let Some(wire) = signer_wire(record) else {
            done.left_out.push(LeftOut::new(&record.name, k("damaged")));
            continue;
        };
        if vault.signers.matching(&wire).is_some() {
            done.held += 1;
            continue;
        }
        if !signer_ok(i, record) {
            continue;
        }
        // Through the allowed_signers reader, so the options are parsed,
        // kept and enforced exactly as for a signer imported from a file.
        let mut line = quoted(&record.name);
        if let Some(options) = record.options.as_deref().filter(|o| !o.trim().is_empty()) {
            line.push(' ');
            line.push_str(options.trim());
        }
        line.push_str(&format!(
            " {} {}",
            record.key_type,
            record.public_key_wire_b64.trim()
        ));
        if vault.signers.import_allowed_signers(&line) > 0 {
            done.signers += 1;
        } else {
            done.left_out
                .push(LeftOut::new(&record.name, k("signer not readable")));
        }
    }

    if let Some(store) = vault.notes.as_deref_mut() {
        for note in notes {
            if store.import_record(note)? {
                done.notes += 1;
            } else {
                done.held += 1;
            }
        }
    } else if !notes.is_empty() {
        done.notes_locked = notes.len();
    }
    Ok(done)
}

fn add_signing_key(
    vault: &mut Vault<'_>,
    name: &str,
    openssh: &Zeroizing<String>,
    done: &mut Summary,
) -> Result<()> {
    if ssh_fingerprint(openssh).is_none() {
        done.left_out.push(LeftOut::new(name, k("damaged")));
        return Ok(());
    }
    if signing_known(vault.signing, openssh) {
        done.held += 1;
        return Ok(());
    }
    let label = free_name(name, |n| {
        vault.signing.entries().iter().any(|e| e.label == n)
    });
    match vault.signing.import(&label, openssh, None, None) {
        Ok(_) => done.signing_keys += 1,
        Err(e @ crate::CoreError::Io { .. }) => return Err(e),
        Err(_) => done
            .left_out
            .push(LeftOut::new(name, k("not a signing key"))),
    }
    Ok(())
}
