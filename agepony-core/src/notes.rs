//! Notes (3.0.0, P15): Android's vault notes, for Desktop.
//!
//! Each note has a title and a body. The body is encrypted with that note's
//! own passphrase, as an ordinary age passphrase (scrypt) file under
//! `notes/<id>.age`, so `age -d` opens a note body without AgePony. The titles
//! live in `notes/index.bin`, sealed with ChaCha20-Poly1305 under a 32-byte key:
//!
//! - with the app lock on, the key comes from the lock secret
//!   ([`crate::lock`]), so titles are private at rest and readable only after
//!   unlocking;
//! - with no lock, the key is random and stored beside the index in
//!   `notes/plain.key`, which keeps one code path but protects nothing. The
//!   Notes screen says so and points at the app lock.
//!
//! The key never changes. With the lock on it lives wrapped inside `lock.json`
//! ([`crate::lock`]); with it off, in `notes/plain.key`. Setting or removing
//! the lock moves the key between the two, so the index is never re-sealed and
//! there is no window where it is sealed under a key nobody holds. Bodies have
//! their own passphrases and are never touched by any of this.

use crate::error::{CoreError, Result, io_at};
use age::secrecy::SecretString;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

const DIR: &str = "notes";
const INDEX: &str = "index.bin";
const PLAIN_KEY: &str = "plain.key";
const AAD: &[u8] = b"agepony.com/notes-index v1";
/// How long a deleted note waits in Recently deleted.
pub const TRASH_RETENTION_DAYS: u64 = 30;

/// A fresh cross-device id for a note: 128 random bits as hex.
fn new_uid() -> String {
    let mut b = [0_u8; 16];
    // Unique is what matters; if the OS has no randomness to give, the time
    // still tells two notes apart.
    if getrandom::fill(&mut b).is_err() {
        return format!("note-{}", crate::clock::now_rfc3339());
    }
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// One note's metadata. The body is not here.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Note {
    /// Stable id, also the body's file stem.
    pub id: String,
    /// Title, searchable.
    pub title: String,
    /// RFC 3339 UTC.
    pub created: String,
    /// RFC 3339 UTC, last edit.
    pub updated: String,
    /// An id that stays the same across devices: the note's id in a backup,
    /// which is what a restore skips by. `id` cannot serve, being a sequential
    /// file stem that two computers both start from.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uid: Option<String>,
}

/// A deleted note waiting to be restored or purged.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrashedNote {
    /// The note.
    pub note: Note,
    /// RFC 3339 UTC.
    pub deleted_at: String,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct Index {
    #[serde(default)]
    version: u32,
    #[serde(default)]
    notes: Vec<Note>,
    #[serde(default)]
    trashed: Vec<TrashedNote>,
}

/// The notes, open with their index key.
pub struct Notes {
    root: PathBuf,
    key: Zeroizing<[u8; 32]>,
    index: Index,
}

impl std::fmt::Debug for Notes {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Notes")
            .field("count", &self.index.notes.len())
            .finish_non_exhaustive()
    }
}

fn seal(key: &[u8; 32], plain: &[u8]) -> Result<Vec<u8>> {
    let mut nonce = [0_u8; 12];
    getrandom::fill(&mut nonce).map_err(|e| CoreError::Note(format!("random: {e}")))?;
    let ct = ChaCha20Poly1305::new(&Key::from(*key))
        .encrypt(
            &Nonce::from(nonce),
            Payload {
                msg: plain,
                aad: AAD,
            },
        )
        .map_err(|_| CoreError::Note("could not seal the notes index".to_owned()))?;
    let mut out = nonce.to_vec();
    out.extend_from_slice(&ct);
    Ok(out)
}

fn open_sealed(key: &[u8; 32], data: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    if data.len() < 12 + 16 {
        return Err(CoreError::Note("the notes index is damaged".to_owned()));
    }
    let (nonce, ct) = data.split_at(12);
    let nonce: [u8; 12] = nonce
        .try_into()
        .map_err(|_| CoreError::Note("the notes index is damaged".to_owned()))?;
    ChaCha20Poly1305::new(&Key::from(*key))
        .decrypt(&Nonce::from(nonce), Payload { msg: ct, aad: AAD })
        .map(Zeroizing::new)
        .map_err(|_| CoreError::Note("the notes index does not open with this key".to_owned()))
}

impl Notes {
    /// The notes directory under `config_dir`.
    #[must_use]
    pub fn dir(config_dir: &Path) -> PathBuf {
        config_dir.join(DIR)
    }

    /// The random key used while no app lock is set, created on first use.
    ///
    /// # Errors
    ///
    /// I/O, or a damaged key file.
    pub fn plain_key(config_dir: &Path) -> Result<Zeroizing<[u8; 32]>> {
        let path = Self::dir(config_dir).join(PLAIN_KEY);
        match std::fs::read(&path) {
            Ok(bytes) => {
                let bytes = Zeroizing::new(bytes);
                let key: [u8; 32] = bytes
                    .as_slice()
                    .try_into()
                    .map_err(|_| CoreError::Note("notes/plain.key is damaged".to_owned()))?;
                Ok(Zeroizing::new(key))
            }
            // Only "not found" means there is no key yet. Any other failure
            // must not be answered by writing a new key over the real one.
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let mut key = Zeroizing::new([0_u8; 32]);
                getrandom::fill(key.as_mut())
                    .map_err(|e| CoreError::Note(format!("random: {e}")))?;
                crate::identity::write_private(&path, key.as_ref())?;
                Ok(key)
            }
            Err(e) => Err(CoreError::Io { path, source: e }),
        }
    }

    /// Store `key` as the no-lock key (the lock is being removed). Written
    /// before `lock.json` goes, so the key is always somewhere.
    ///
    /// # Errors
    ///
    /// I/O.
    pub fn store_plain_key(config_dir: &Path, key: &[u8; 32]) -> Result<()> {
        crate::identity::write_private(&Self::dir(config_dir).join(PLAIN_KEY), key)
    }

    /// Delete the no-lock key (after the index moved to a lock-derived key).
    ///
    /// # Errors
    ///
    /// I/O other than "already gone".
    pub fn forget_plain_key(config_dir: &Path) -> Result<()> {
        let path = Self::dir(config_dir).join(PLAIN_KEY);
        match std::fs::remove_file(&path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(CoreError::Io { path, source: e }),
        }
    }

    /// Open the notes with `key`. A missing index is an empty notebook.
    ///
    /// # Errors
    ///
    /// A damaged index, or one sealed under a different key.
    pub fn open(config_dir: &Path, key: Zeroizing<[u8; 32]>) -> Result<Self> {
        let root = Self::dir(config_dir);
        let path = root.join(INDEX);
        let index = match std::fs::read(&path) {
            Ok(data) => {
                let plain = open_sealed(&key, &data)?;
                serde_json::from_slice(&plain)
                    .map_err(|_| CoreError::Note("the notes index is damaged".to_owned()))?
            }
            // Only a missing index is an empty notebook; an unreadable one is
            // an error, never an empty list a later save would write over it.
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Index {
                version: 1,
                ..Index::default()
            },
            Err(e) => return Err(CoreError::Io { path, source: e }),
        };
        let mut notes = Self { root, key, index };
        notes.purge_expired()?;
        Ok(notes)
    }

    fn save(&self) -> Result<()> {
        let json = Zeroizing::new(serde_json::to_vec(&self.index)?);
        let sealed = seal(&self.key, &json)?;
        crate::identity::write_private(&self.root.join(INDEX), &sealed)
    }

    fn body_path(&self, id: &str) -> PathBuf {
        self.root.join(format!("{id}.age"))
    }

    fn trash_path(&self, id: &str) -> PathBuf {
        self.root.join("trash").join(format!("{id}.age"))
    }

    /// Notes, most recently edited first, optionally filtered by `query`
    /// (case-insensitive, title only: bodies are encrypted).
    #[must_use]
    pub fn list(&self, query: &str) -> Vec<&Note> {
        let q = query.trim().to_lowercase();
        let mut out: Vec<&Note> = self
            .index
            .notes
            .iter()
            .filter(|n| q.is_empty() || n.title.to_lowercase().contains(&q))
            .collect();
        out.sort_by(|a, b| b.updated.cmp(&a.updated));
        out
    }

    /// One note's metadata.
    #[must_use]
    pub fn get(&self, id: &str) -> Option<&Note> {
        self.index.notes.iter().find(|n| n.id == id)
    }

    /// Deleted notes.
    #[must_use]
    pub fn trashed(&self) -> &[TrashedNote] {
        &self.index.trashed
    }

    fn next_id(&self) -> String {
        // Also skip ids whose body or trash file exists, so an orphaned body
        // (a lost index, a failed delete) is never overwritten.
        let taken = |c: &str| {
            self.index.notes.iter().any(|n| n.id == c)
                || self.index.trashed.iter().any(|t| t.note.id == c)
                || self.body_path(c).exists()
                || self.trash_path(c).exists()
        };
        let mut n = self.index.notes.len() + self.index.trashed.len() + 1;
        loop {
            let candidate = format!("note-{n:04}");
            if !taken(&candidate) {
                return candidate;
            }
            n += 1;
        }
    }

    fn write_body(&self, id: &str, body: &str, passphrase: &SecretString) -> Result<()> {
        use age::secrecy::ExposeSecret as _;
        if passphrase.expose_secret().is_empty() {
            return Err(CoreError::Note("A note needs a passphrase.".to_owned()));
        }
        let ct = crate::encrypt::encrypt_bytes(
            body.as_bytes(),
            crate::encrypt::To::Passphrase(passphrase.clone()),
            false,
        )?;
        crate::identity::write_private(&self.body_path(id), &ct)
    }

    /// Create a note. Returns its id.
    ///
    /// # Errors
    ///
    /// An empty passphrase, or I/O.
    pub fn create(&mut self, title: &str, body: &str, passphrase: &SecretString) -> Result<String> {
        let id = self.next_id();
        self.write_body(&id, body, passphrase)?;
        let now = crate::clock::now_rfc3339();
        self.index.notes.push(Note {
            id: id.clone(),
            title: title.trim().to_owned(),
            created: now.clone(),
            updated: now,
            uid: Some(new_uid()),
        });
        self.save()?;
        Ok(id)
    }

    /// Every note as a backup record: title, times, and the body still sealed
    /// under the note's own passphrase. Notes in Recently deleted are left
    /// out. A note made before notes had a cross-device id gets one now.
    ///
    /// # Errors
    ///
    /// I/O reading a body or saving the index.
    pub fn export_records(&mut self) -> Result<Vec<crate::portability::records::Note>> {
        use base64::Engine as _;
        let mut assigned = false;
        for note in &mut self.index.notes {
            if note.uid.is_none() {
                note.uid = Some(new_uid());
                assigned = true;
            }
        }
        if assigned {
            self.save()?;
        }
        let mut out = Vec::new();
        for note in &self.index.notes {
            let path = self.body_path(&note.id);
            let body = std::fs::read(&path).map_err(crate::error::io_at(&path))?;
            out.push(crate::portability::records::Note {
                id: note.uid.clone().unwrap_or_else(|| note.id.clone()),
                title: note.title.clone(),
                body_ciphertext_b64: base64::engine::general_purpose::STANDARD.encode(body),
                created_at: crate::portability::millis_of(&note.created),
                updated_at: crate::portability::millis_of(&note.updated),
            });
        }
        Ok(out)
    }

    /// Whether a note with this backup id is already here, Recently deleted
    /// included, in any letter case.
    #[must_use]
    pub fn holds(&self, backup_id: &str) -> bool {
        let same = |n: &Note| {
            n.uid
                .as_deref()
                .is_some_and(|u| u.eq_ignore_ascii_case(backup_id))
        };
        self.index.notes.iter().any(same) || self.index.trashed.iter().any(|t| same(&t.note))
    }

    /// Add a note from a backup record. The body is written as it is, still
    /// under its own passphrase. Returns false, writing nothing, for a note
    /// already held.
    ///
    /// # Errors
    ///
    /// [`CoreError::Note`] for a body that does not decode, or I/O.
    pub fn import_record(&mut self, record: &crate::portability::records::Note) -> Result<bool> {
        use base64::Engine as _;
        if self.holds(&record.id) {
            return Ok(false);
        }
        let body = base64::engine::general_purpose::STANDARD
            .decode(record.body_ciphertext_b64.trim())
            .map_err(|_| CoreError::Note("That note's contents are damaged.".to_owned()))?;
        let id = self.next_id();
        crate::identity::write_private(&self.body_path(&id), &body)?;
        self.index.notes.push(Note {
            id,
            title: record.title.trim().to_owned(),
            created: crate::portability::rfc3339_of(record.created_at),
            updated: crate::portability::rfc3339_of(record.updated_at),
            uid: Some(record.id.clone()),
        });
        self.save()?;
        Ok(true)
    }

    /// Open a note's body with its passphrase.
    ///
    /// # Errors
    ///
    /// [`CoreError::Note`] for a wrong passphrase or a missing note, or a
    /// memory refusal from the scrypt guard.
    pub fn open_body(&self, id: &str, passphrase: &SecretString) -> Result<Zeroizing<String>> {
        let path = self.body_path(id);
        let ct = std::fs::read(&path).map_err(io_at(&path))?;
        let plain = crate::decrypt::decrypt_bytes(
            &ct,
            crate::decrypt::With::Passphrase(passphrase.clone()),
        )
        .map_err(|e| match e {
            CoreError::Decrypt(_) => CoreError::Note("Wrong passphrase.".to_owned()),
            other => other,
        })?;
        String::from_utf8(plain.to_vec())
            .map(Zeroizing::new)
            .map_err(|_| CoreError::Note("This note is not text.".to_owned()))
    }

    /// Replace a note's title and body, re-encrypting the body with
    /// `passphrase` (the same one, or a new one).
    ///
    /// # Errors
    ///
    /// A missing note, an empty passphrase, or I/O.
    pub fn update(
        &mut self,
        id: &str,
        title: &str,
        body: &str,
        passphrase: &SecretString,
    ) -> Result<()> {
        if self.get(id).is_none() {
            return Err(CoreError::Note("That note no longer exists.".to_owned()));
        }
        self.write_body(id, body, passphrase)?;
        if let Some(n) = self.index.notes.iter_mut().find(|n| n.id == id) {
            n.title = title.trim().to_owned();
            n.updated = crate::clock::now_rfc3339();
        }
        self.save()
    }

    /// Move a note to Recently deleted.
    ///
    /// # Errors
    ///
    /// I/O.
    pub fn delete(&mut self, id: &str) -> Result<()> {
        let Some(pos) = self.index.notes.iter().position(|n| n.id == id) else {
            return Ok(());
        };
        // Move the file first; the index changes only once that worked.
        let from = self.body_path(id);
        let to = self.trash_path(id);
        if let Some(dir) = to.parent() {
            std::fs::create_dir_all(dir).map_err(io_at(dir))?;
        }
        if from.exists() {
            std::fs::rename(&from, &to).map_err(io_at(&to))?;
        }
        let note = self.index.notes.remove(pos);
        self.index.trashed.push(TrashedNote {
            note,
            deleted_at: crate::clock::now_rfc3339(),
        });
        self.save()
    }

    /// Bring a note back from Recently deleted.
    ///
    /// # Errors
    ///
    /// I/O.
    pub fn restore(&mut self, id: &str) -> Result<()> {
        let Some(pos) = self.index.trashed.iter().position(|t| t.note.id == id) else {
            return Ok(());
        };
        let from = self.trash_path(id);
        if from.exists() {
            std::fs::rename(&from, self.body_path(id)).map_err(io_at(&from))?;
        }
        let t = self.index.trashed.remove(pos);
        self.index.notes.push(t.note);
        self.save()
    }

    /// Remove a deleted note for good.
    ///
    /// # Errors
    ///
    /// I/O.
    pub fn purge(&mut self, id: &str) -> Result<()> {
        self.index.trashed.retain(|t| t.note.id != id);
        let _ = std::fs::remove_file(self.trash_path(id));
        self.save()
    }

    fn purge_expired(&mut self) -> Result<()> {
        let cutoff = crate::clock::rfc3339_days_ago(TRASH_RETENTION_DAYS);
        let (old, keep): (Vec<_>, Vec<_>) = std::mem::take(&mut self.index.trashed)
            .into_iter()
            .partition(|t| t.deleted_at < cutoff);
        self.index.trashed = keep;
        if old.is_empty() {
            return Ok(());
        }
        for t in old {
            let _ = std::fs::remove_file(self.trash_path(&t.note.id));
        }
        self.save()
    }

    /// Delete every note, trash and key file (panic wipe, duress).
    ///
    /// # Errors
    ///
    /// I/O other than "already gone".
    pub fn wipe(config_dir: &Path) -> Result<()> {
        let dir = Self::dir(config_dir);
        match std::fs::remove_dir_all(&dir) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(CoreError::Io {
                path: dir,
                source: e,
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join("agepony-notes-tests").join(name);
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn pass(s: &str) -> SecretString {
        SecretString::from(s.to_owned())
    }

    #[test]
    fn create_open_edit_and_search() {
        let d = dir("basic");
        let mut notes = Notes::open(&d, Notes::plain_key(&d).unwrap()).unwrap();
        let id = notes
            .create("Bank PINs", "1234 and 5678", &pass("horse battery"))
            .unwrap();
        assert_eq!(notes.list("bank").len(), 1);
        assert!(notes.list("nope").is_empty());
        assert_eq!(
            &*notes.open_body(&id, &pass("horse battery")).unwrap(),
            "1234 and 5678"
        );
        assert!(matches!(
            notes.open_body(&id, &pass("wrong")),
            Err(CoreError::Note(_))
        ));
        notes
            .update(&id, "Bank", "changed", &pass("new pass"))
            .unwrap();
        assert_eq!(
            &*notes.open_body(&id, &pass("new pass")).unwrap(),
            "changed"
        );

        // Reopen from disk with the same key.
        let notes = Notes::open(&d, Notes::plain_key(&d).unwrap()).unwrap();
        assert_eq!(notes.get(&id).unwrap().title, "Bank");
    }

    #[test]
    fn titles_are_sealed_and_the_key_can_move() {
        let d = dir("rekey");
        let mut notes = Notes::open(&d, Notes::plain_key(&d).unwrap()).unwrap();
        notes.create("secret title", "b", &pass("p p p p")).unwrap();
        let raw = std::fs::read(Notes::dir(&d).join(INDEX)).unwrap();
        assert!(!raw.windows(6).any(|w| w == b"secret"));

        // The key moves (into lock.json and back) but never changes.
        let key = Notes::plain_key(&d).unwrap();
        Notes::forget_plain_key(&d).unwrap();
        assert!(
            Notes::open(&d, Zeroizing::new([8_u8; 32])).is_err(),
            "wrong key"
        );
        Notes::store_plain_key(&d, &key).unwrap();
        let reopened = Notes::open(&d, Notes::plain_key(&d).unwrap()).unwrap();
        assert_eq!(reopened.list("").len(), 1);
    }

    #[test]
    fn a_new_note_never_reuses_an_orphaned_body() {
        let d = dir("orphan");
        let mut notes = Notes::open(&d, Notes::plain_key(&d).unwrap()).unwrap();
        notes.create("one", "first body", &pass("p p p p")).unwrap();
        // The index is lost; the body file stays.
        std::fs::remove_file(Notes::dir(&d).join(INDEX)).unwrap();
        let mut notes = Notes::open(&d, Notes::plain_key(&d).unwrap()).unwrap();
        let id = notes
            .create("two", "second body", &pass("p p p p"))
            .unwrap();
        assert_ne!(id, "note-0001");
        let orphan = std::fs::read(Notes::dir(&d).join("note-0001.age")).unwrap();
        let pt = crate::decrypt::decrypt_bytes(
            &orphan,
            crate::decrypt::With::Passphrase(pass("p p p p")),
        )
        .unwrap();
        assert_eq!(&pt[..], b"first body");
    }

    #[test]
    fn bodies_are_plain_age_passphrase_files() {
        let d = dir("age");
        let mut notes = Notes::open(&d, Notes::plain_key(&d).unwrap()).unwrap();
        let id = notes
            .create("t", "readable by age -d", &pass("pp pp pp"))
            .unwrap();
        let ct = std::fs::read(Notes::dir(&d).join(format!("{id}.age"))).unwrap();
        let pt =
            crate::decrypt::decrypt_bytes(&ct, crate::decrypt::With::Passphrase(pass("pp pp pp")))
                .unwrap();
        assert_eq!(&pt[..], b"readable by age -d");
    }

    #[test]
    fn delete_restore_purge_and_wipe() {
        let d = dir("trash");
        let mut notes = Notes::open(&d, Notes::plain_key(&d).unwrap()).unwrap();
        let id = notes.create("t", "b", &pass("p p p p")).unwrap();
        notes.delete(&id).unwrap();
        assert!(notes.list("").is_empty());
        assert_eq!(notes.trashed().len(), 1);
        notes.restore(&id).unwrap();
        assert_eq!(&*notes.open_body(&id, &pass("p p p p")).unwrap(), "b");
        notes.delete(&id).unwrap();
        notes.purge(&id).unwrap();
        assert!(notes.trashed().is_empty());
        Notes::wipe(&d).unwrap();
        assert!(!Notes::dir(&d).exists());
    }

    #[test]
    fn an_empty_passphrase_is_refused() {
        let d = dir("empty");
        let mut notes = Notes::open(&d, Notes::plain_key(&d).unwrap()).unwrap();
        assert!(notes.create("t", "b", &pass("")).is_err());
    }
}
