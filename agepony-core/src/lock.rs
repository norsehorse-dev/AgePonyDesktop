//! The app lock: a PIN or password in front of the whole app, with an optional
//! duress PIN that wipes everything (3.0.0, P10).
//!
//! Desktop's counterpart of Android's vault password and duress PIN, built to
//! the same design as PGPony Desktop 3.1.0's app lock so the two desktop apps
//! behave alike:
//!
//! - The secret is never stored. `lock.json` holds an Argon2id salt and a
//!   verifier derived from the Argon2id output. The same output also yields a
//!   key-wrapping key, and `lock.json` carries the notes key
//!   ([`crate::notes`]) wrapped under it, so note titles are private at rest
//!   while the lock is on. The notes key itself never changes: setting,
//!   changing or removing the lock only rewraps it, in the same single write
//!   as the new verifier, so there is no moment where the notes are sealed
//!   under a key nobody can derive.
//! - Checks of the current secret in Settings are counted and backed off like
//!   the lock screen, so Settings is not a free guessing oracle.
//! - A duress secret has its own salt and verifier. Every attempt derives both,
//!   the real one and the duress one (or a decoy when no duress is set), so the
//!   time an attempt takes does not tell them apart.
//! - Wrong attempts are counted before they are checked and persisted, so
//!   quitting mid-attempt does not make a guess free. After
//!   [`BACKOFF_AFTER`] in a row every further try waits: 30 seconds, doubling,
//!   capped at an hour (Android's `UnlockAttempts`). An optional setting erases
//!   everything after [`ERASE_AFTER`].
//!
//! Desktop has no monotonic clock that survives a restart, so waits use the
//! wall clock; a clock set backwards restarts the current wait from then.
//! Setting it forward does skip a wait, which is why the wait is paired with
//! Argon2id's own cost rather than relied on alone.

use crate::error::{CoreError, Result};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

/// Wrong attempts allowed before waits begin.
pub const BACKOFF_AFTER: u32 = 5;
/// Wrong attempts after which the optional erase setting wipes everything.
pub const ERASE_AFTER: u32 = 10;
/// Shortest PIN.
pub const MIN_PIN: usize = 6;
/// Longest PIN.
pub const MAX_PIN: usize = 16;
/// Shortest password.
pub const MIN_PASSWORD: usize = 8;

/// Two 32-byte keys from one derivation: the verifier and the key-wrapping
/// key.
type KeyPair = (Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>);

const FIRST_WAIT_SECS: u64 = 30;
const MAX_WAIT_SECS: u64 = 60 * 60;
const SALT_LEN: usize = 16;
const FILE_NAME: &str = "lock.json";

/// PIN (digits) or password.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum SecretKind {
    /// 6 to 16 digits.
    Pin,
    /// 8 characters or more.
    Password,
}

impl SecretKind {
    /// "PIN" or "password", for sentences.
    #[must_use]
    pub fn noun(self) -> &'static str {
        match self {
            SecretKind::Pin => "PIN",
            SecretKind::Password => "password",
        }
    }

    /// Check a new secret against the length rules.
    ///
    /// # Errors
    ///
    /// [`CoreError::Lock`] saying what is wrong with it.
    pub fn validate(self, secret: &str) -> Result<()> {
        match self {
            SecretKind::Pin => {
                if !secret.chars().all(|c| c.is_ascii_digit()) {
                    return Err(CoreError::Lock("A PIN is digits only.".to_owned()));
                }
                if !(MIN_PIN..=MAX_PIN).contains(&secret.len()) {
                    return Err(CoreError::Lock(format!(
                        "A PIN is {MIN_PIN} to {MAX_PIN} digits."
                    )));
                }
            }
            SecretKind::Password => {
                if secret.chars().count() < MIN_PASSWORD {
                    return Err(CoreError::Lock(format!(
                        "A password is at least {MIN_PASSWORD} characters."
                    )));
                }
            }
        }
        Ok(())
    }
}

/// A salt and the verifier derived with it.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Verifier {
    salt: String,
    verifier: String,
}

/// What is on disk. No secret, nothing that reveals one without Argon2id work.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct LockFile {
    version: u32,
    kind: SecretKind,
    real: Verifier,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    duress: Option<Verifier>,
    /// The notes key wrapped under the real secret's wrapping key:
    /// base64(nonce || ChaCha20-Poly1305 ciphertext).
    notes_key: String,
    /// Lock after this many minutes without input, or away from the window.
    idle_minutes: u32,
    /// Erase everything after [`ERASE_AFTER`] wrong attempts.
    #[serde(default)]
    erase_after_failures: bool,
    #[serde(default)]
    failures: u32,
    #[serde(default)]
    last_attempt: i64,
}

/// The result of one unlock attempt.
#[derive(Debug)]
pub enum Attempt {
    /// The real secret. Carries the notes key.
    Unlocked(Zeroizing<[u8; 32]>),
    /// The duress secret: the caller wipes everything, silently.
    Duress,
    /// Wrong. `erase` is set when the erase-after-failures setting has just
    /// been reached, and the caller wipes everything.
    Wrong {
        /// Wrong attempts in a row so far.
        failures: u32,
        /// Erase now.
        erase: bool,
    },
    /// Too many wrong attempts: try again after this many seconds. Nothing was
    /// checked or counted.
    Wait(u64),
}

/// The app lock, loaded from the config directory.
#[derive(Debug)]
pub struct AppLock {
    path: PathBuf,
    file: Option<LockFile>,
}

/// The wait after `failures` wrong attempts: 0, then 30 s doubling to an hour.
#[must_use]
pub fn wait_for(failures: u32) -> u64 {
    if failures < BACKOFF_AFTER {
        return 0;
    }
    let doublings = (failures - BACKOFF_AFTER).min(10);
    (FIRST_WAIT_SECS << doublings).min(MAX_WAIT_SECS)
}

/// "30 seconds", "4 minutes", "1 hour".
#[must_use]
pub fn describe_wait(secs: u64) -> String {
    let secs = secs.max(1);
    if secs < 90 {
        if secs == 1 {
            "1 second".to_owned()
        } else {
            format!("{secs} seconds")
        }
    } else if secs < 3600 {
        format!("{} minutes", secs.div_ceil(60))
    } else {
        "1 hour".to_owned()
    }
}

/// Argon2id parameters: 64 MiB, 3 passes, 1 lane (OWASP's second
/// recommendation). Cheaper in tests so the suite stays fast.
fn params() -> argon2::Params {
    #[cfg(not(test))]
    let (m, t) = (64 * 1024, 3);
    #[cfg(test)]
    let (m, t) = (256, 1);
    argon2::Params::new(m, t, 1, Some(32)).unwrap_or_default()
}

/// Argon2id(secret, salt), then split into a verifier and a key-wrapping key
/// with HKDF so neither reveals the other.
fn derive(secret: &str, salt: &[u8]) -> Result<KeyPair> {
    let argon = argon2::Argon2::new(
        argon2::Algorithm::Argon2id,
        argon2::Version::V0x13,
        params(),
    );
    let mut out = Zeroizing::new([0_u8; 32]);
    argon
        .hash_password_into(secret.as_bytes(), salt, out.as_mut())
        .map_err(|e| CoreError::Lock(format!("Argon2id: {e}")))?;
    let hk = hkdf::Hkdf::<sha2::Sha256>::new(Some(b"agepony.com/lock v1"), out.as_ref());
    let mut verifier = Zeroizing::new([0_u8; 32]);
    let mut key = Zeroizing::new([0_u8; 32]);
    hk.expand(b"verifier", verifier.as_mut())
        .and_then(|()| hk.expand(b"wrapping key", key.as_mut()))
        .map_err(|_| CoreError::Lock("HKDF length".to_owned()))?;
    Ok((verifier, key))
}

fn random_salt() -> Result<[u8; SALT_LEN]> {
    let mut salt = [0_u8; SALT_LEN];
    getrandom::fill(&mut salt).map_err(|e| CoreError::Lock(format!("random: {e}")))?;
    Ok(salt)
}

fn make_verifier(secret: &str) -> Result<(Verifier, Zeroizing<[u8; 32]>)> {
    let salt = random_salt()?;
    let (v, key) = derive(secret, &salt)?;
    Ok((
        Verifier {
            salt: B64.encode(salt),
            verifier: B64.encode(&v[..]),
        },
        key,
    ))
}

/// Constant-time check of `secret` against `v`; returns the derived key.
fn check(secret: &str, v: &Verifier) -> Result<(bool, Zeroizing<[u8; 32]>)> {
    let salt = B64
        .decode(&v.salt)
        .map_err(|_| CoreError::Lock("lock.json is damaged".to_owned()))?;
    let stored = B64
        .decode(&v.verifier)
        .map_err(|_| CoreError::Lock("lock.json is damaged".to_owned()))?;
    let (got, key) = derive(secret, &salt)?;
    let mut diff = u8::from(stored.len() != 32);
    for (a, b) in stored.iter().zip(got.iter()) {
        diff |= a ^ b;
    }
    Ok((diff == 0, key))
}

const WRAP_AAD: &[u8] = b"agepony.com/lock notes-key v1";

fn damaged() -> CoreError {
    CoreError::Lock("lock.json is damaged".to_owned())
}

fn wrap(kek: &[u8; 32], notes_key: &[u8; 32]) -> Result<String> {
    let mut nonce = [0_u8; 12];
    getrandom::fill(&mut nonce).map_err(|e| CoreError::Lock(format!("random: {e}")))?;
    let ct = ChaCha20Poly1305::new(&Key::from(*kek))
        .encrypt(
            &Nonce::from(nonce),
            Payload {
                msg: notes_key,
                aad: WRAP_AAD,
            },
        )
        .map_err(|_| CoreError::Lock("could not wrap the notes key".to_owned()))?;
    let mut out = nonce.to_vec();
    out.extend_from_slice(&ct);
    Ok(B64.encode(out))
}

fn unwrap_key(kek: &[u8; 32], wrapped: &str) -> Result<Zeroizing<[u8; 32]>> {
    let data = B64.decode(wrapped).map_err(|_| damaged())?;
    if data.len() < 12 {
        return Err(damaged());
    }
    let (nonce, ct) = data.split_at(12);
    let nonce: [u8; 12] = nonce.try_into().map_err(|_| damaged())?;
    let plain = Zeroizing::new(
        ChaCha20Poly1305::new(&Key::from(*kek))
            .decrypt(
                &Nonce::from(nonce),
                Payload {
                    msg: ct,
                    aad: WRAP_AAD,
                },
            )
            .map_err(|_| damaged())?,
    );
    let key: [u8; 32] = plain.as_slice().try_into().map_err(|_| damaged())?;
    Ok(Zeroizing::new(key))
}

impl AppLock {
    /// Load the lock from `config_dir` (absent means no lock).
    ///
    /// # Errors
    ///
    /// An unreadable or malformed `lock.json`. The caller must treat that as
    /// locked-and-broken, never as unlocked.
    pub fn open(config_dir: &Path) -> Result<Self> {
        let path = config_dir.join(FILE_NAME);
        // Only "not found" means no lock. Any other failure to read it is an
        // error, which the app treats as locked: never fall open.
        let file = match std::fs::read_to_string(&path) {
            Ok(text) => Some(serde_json::from_str(&text).map_err(|_| damaged())?),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => return Err(CoreError::Io { path, source: e }),
        };
        Ok(Self { path, file })
    }

    /// Whether a lock is set.
    #[must_use]
    pub fn is_set(&self) -> bool {
        self.file.is_some()
    }

    /// PIN or password, when set.
    #[must_use]
    pub fn kind(&self) -> Option<SecretKind> {
        self.file.as_ref().map(|f| f.kind)
    }

    /// Whether a duress secret is set.
    #[must_use]
    pub fn has_duress(&self) -> bool {
        self.file.as_ref().is_some_and(|f| f.duress.is_some())
    }

    /// Idle minutes before locking (default 5).
    #[must_use]
    pub fn idle_minutes(&self) -> u32 {
        self.file.as_ref().map_or(5, |f| f.idle_minutes)
    }

    /// Whether the erase-after-failures setting is on.
    #[must_use]
    pub fn erase_after_failures(&self) -> bool {
        self.file.as_ref().is_some_and(|f| f.erase_after_failures)
    }

    /// Wrong attempts in a row so far.
    #[must_use]
    pub fn failures(&self) -> u32 {
        self.file.as_ref().map_or(0, |f| f.failures)
    }

    /// Seconds until the next attempt may be made at Unix time `now`. A clock
    /// that is behind the last attempt counts the wait from now.
    #[must_use]
    pub fn remaining_wait(&self, now: i64) -> u64 {
        let Some(f) = &self.file else { return 0 };
        let wait = wait_for(f.failures);
        if wait == 0 {
            return 0;
        }
        let elapsed = u64::try_from(now.saturating_sub(f.last_attempt)).unwrap_or(0);
        wait.saturating_sub(elapsed)
    }

    /// Write `f` to disk.
    fn save_file(&self, f: &LockFile) -> Result<()> {
        let text = Zeroizing::new(serde_json::to_string_pretty(f)?);
        crate::identity::write_private(&self.path, text.as_bytes())
    }

    fn current_file(&self) -> Result<&LockFile> {
        self.file
            .as_ref()
            .ok_or_else(|| CoreError::Lock("No lock is set.".to_owned()))
    }

    /// Apply `edit` to a copy, save it, and only then adopt it, so a failed
    /// save leaves memory and disk agreeing.
    fn update(&mut self, edit: impl FnOnce(&mut LockFile)) -> Result<()> {
        let mut next = self.current_file()?.clone();
        edit(&mut next);
        self.save_file(&next)?;
        self.file = Some(next);
        Ok(())
    }

    /// Set a lock where there is none, wrapping `notes_key` (the key the notes
    /// index is already sealed under) inside it. The caller then deletes the
    /// no-lock key file.
    ///
    /// # Errors
    ///
    /// [`CoreError::Lock`] if one is already set or the secret breaks the
    /// rules, or an I/O error.
    pub fn set(&mut self, kind: SecretKind, secret: &str, notes_key: &[u8; 32]) -> Result<()> {
        if self.is_set() {
            return Err(CoreError::Lock("A lock is already set.".to_owned()));
        }
        kind.validate(secret)?;
        let (real, kek) = make_verifier(secret)?;
        let next = LockFile {
            version: 1,
            kind,
            real,
            duress: None,
            notes_key: wrap(&kek, notes_key)?,
            idle_minutes: 5,
            erase_after_failures: false,
            failures: 0,
            last_attempt: 0,
        };
        self.save_file(&next)?;
        self.file = Some(next);
        Ok(())
    }

    /// Restart the wait from `now` if the clock went backwards.
    fn normalise_clock(&mut self, now: i64) -> Result<()> {
        if self.file.as_ref().is_some_and(|f| now < f.last_attempt) {
            self.update(|f| f.last_attempt = now)?;
        }
        Ok(())
    }

    /// Count one attempt and persist it before anything is checked.
    fn count_attempt(&mut self, now: i64) -> Result<LockFile> {
        self.update(|f| {
            f.failures = f.failures.saturating_add(1);
            f.last_attempt = now;
        })?;
        Ok(self.current_file()?.clone())
    }

    /// Forget the count after a success. A failure to save is not fatal: the
    /// worst case is a stale count on the next launch, never a refused unlock.
    fn reset_count(&mut self) {
        let _ = self.update(|f| {
            f.failures = 0;
            f.last_attempt = 0;
        });
    }

    /// Check the current secret for a Settings change, counted and backed off
    /// like the lock screen. Returns the wrapping key.
    fn require_current(&mut self, current: &str, now: i64) -> Result<Zeroizing<[u8; 32]>> {
        self.normalise_clock(now)?;
        let wait = self.remaining_wait(now);
        if wait > 0 {
            return Err(CoreError::Lock(format!(
                "Too many wrong attempts. Try again in {}.",
                describe_wait(wait)
            )));
        }
        let f = self.count_attempt(now)?;
        let (ok, kek) = check(current, &f.real)?;
        if ok {
            self.reset_count();
            Ok(kek)
        } else {
            Err(CoreError::Lock(format!(
                "That isn't your current {}.",
                f.kind.noun()
            )))
        }
    }

    /// Change the secret (and possibly its kind). The notes key is rewrapped
    /// in the same write; the notes index is untouched.
    ///
    /// # Errors
    ///
    /// A wrong current secret, a new one that breaks the rules or equals the
    /// duress secret, or I/O.
    pub fn change(
        &mut self,
        current: &str,
        kind: SecretKind,
        new_secret: &str,
        now: i64,
    ) -> Result<()> {
        kind.validate(new_secret)?;
        if self.has_duress() && self.kind() != Some(kind) {
            return Err(CoreError::Lock(format!(
                "Remove the duress {} first to switch between a password and a PIN.",
                self.kind().map_or("PIN", SecretKind::noun)
            )));
        }
        let old_kek = self.require_current(current, now)?;
        let f = self.current_file()?.clone();
        if let Some(d) = &f.duress {
            if check(new_secret, d)?.0 {
                return Err(CoreError::Lock(format!(
                    "It must differ from your duress {}.",
                    kind.noun()
                )));
            }
        }
        let notes_key = unwrap_key(&old_kek, &f.notes_key)?;
        let (real, new_kek) = make_verifier(new_secret)?;
        let wrapped = wrap(&new_kek, &notes_key)?;
        // Verifier and wrapped notes key change in one write.
        self.update(|f| {
            f.kind = kind;
            f.real = real;
            f.notes_key = wrapped;
        })
    }

    /// First half of removing the lock: check the current secret and return
    /// the notes key. The caller stores it as the no-lock key
    /// ([`crate::notes::Notes::store_plain_key`]) and only then calls
    /// [`AppLock::finish_remove`], so the notes stay readable whatever happens
    /// in between.
    ///
    /// # Errors
    ///
    /// A wrong current secret, or a damaged lock file.
    pub fn begin_remove(&mut self, current: &str, now: i64) -> Result<Zeroizing<[u8; 32]>> {
        let kek = self.require_current(current, now)?;
        unwrap_key(&kek, &self.current_file()?.notes_key)
    }

    /// Second half of removing the lock: delete `lock.json` (the duress
    /// secret goes with it).
    ///
    /// # Errors
    ///
    /// I/O other than "already gone".
    pub fn finish_remove(&mut self) -> Result<()> {
        self.wipe()
    }

    /// Set the duress secret.
    ///
    /// # Errors
    ///
    /// A wrong current secret, a duress secret equal to the real one or
    /// breaking the rules, or I/O.
    pub fn set_duress(&mut self, current: &str, duress: &str, now: i64) -> Result<()> {
        let kind = self.kind().unwrap_or(SecretKind::Pin);
        kind.validate(duress)?;
        self.require_current(current, now)?;
        if duress == current {
            return Err(CoreError::Lock(format!(
                "The duress {} must differ from your real one.",
                kind.noun()
            )));
        }
        let (v, _) = make_verifier(duress)?;
        self.update(|f| f.duress = Some(v))
    }

    /// Remove the duress secret.
    ///
    /// # Errors
    ///
    /// A wrong current secret, or I/O.
    pub fn remove_duress(&mut self, current: &str, now: i64) -> Result<()> {
        self.require_current(current, now)?;
        self.update(|f| f.duress = None)
    }

    /// Set the idle timeout.
    ///
    /// # Errors
    ///
    /// I/O.
    pub fn set_idle_minutes(&mut self, minutes: u32) -> Result<()> {
        self.update(|f| f.idle_minutes = minutes.clamp(1, 60))
    }

    /// Turn erase-after-failures on or off.
    ///
    /// # Errors
    ///
    /// I/O.
    pub fn set_erase_after_failures(&mut self, on: bool) -> Result<()> {
        self.update(|f| f.erase_after_failures = on)
    }

    /// One unlock attempt at Unix time `now`.
    ///
    /// # Errors
    ///
    /// A damaged lock file, or the attempt counter cannot be saved (in which
    /// case nothing is checked: a guess that cannot be counted is not made).
    pub fn attempt(&mut self, secret: &str, now: i64) -> Result<Attempt> {
        self.normalise_clock(now)?;
        let wait = self.remaining_wait(now);
        if wait > 0 {
            return Ok(Attempt::Wait(wait));
        }
        // Count first, persist, then check.
        let f = self.count_attempt(now)?;

        // Both derivations, every time, in the same order.
        let (real_ok, kek) = check(secret, &f.real)?;
        let duress_ok = match &f.duress {
            Some(d) => check(secret, d)?.0,
            None => {
                let decoy = Verifier {
                    salt: B64.encode(random_salt()?),
                    verifier: B64.encode([0_u8; 32]),
                };
                let _ = check(secret, &decoy)?;
                false
            }
        };

        if real_ok {
            let notes_key = unwrap_key(&kek, &f.notes_key)?;
            self.reset_count();
            return Ok(Attempt::Unlocked(notes_key));
        }
        if duress_ok {
            // A duress success resets the counter too, so the counter never
            // tells the decoy from the real thing.
            self.reset_count();
            return Ok(Attempt::Duress);
        }
        Ok(Attempt::Wrong {
            failures: f.failures,
            erase: f.erase_after_failures && f.failures >= ERASE_AFTER,
        })
    }

    /// Delete the lock file (part of a wipe, or removing the lock).
    ///
    /// # Errors
    ///
    /// I/O other than "already gone".
    pub fn wipe(&mut self) -> Result<()> {
        match std::fs::remove_file(&self.path) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(CoreError::Io {
                    path: self.path.clone(),
                    source: e,
                });
            }
        }
        self.file = None;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NK: [u8; 32] = [42; 32];

    fn dir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join("agepony-lock-tests").join(name);
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn unlock_key(lock: &mut AppLock, secret: &str, now: i64) -> [u8; 32] {
        match lock.attempt(secret, now).unwrap() {
            Attempt::Unlocked(k) => *k,
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn rules_for_pins_and_passwords() {
        assert!(SecretKind::Pin.validate("123456").is_ok());
        assert!(SecretKind::Pin.validate("12345").is_err());
        assert!(SecretKind::Pin.validate("12345a").is_err());
        assert!(SecretKind::Pin.validate(&"1".repeat(17)).is_err());
        assert!(SecretKind::Password.validate("horse ok").is_ok());
        assert!(SecretKind::Password.validate("short").is_err());
    }

    #[test]
    fn the_secret_is_never_written_and_unlock_returns_the_notes_key() {
        let d = dir("roundtrip");
        let mut lock = AppLock::open(&d).unwrap();
        lock.set(SecretKind::Pin, "246810", &NK).unwrap();
        let text = std::fs::read_to_string(d.join(FILE_NAME)).unwrap();
        assert!(!text.contains("246810"));
        let mut lock = AppLock::open(&d).unwrap();
        assert_eq!(unlock_key(&mut lock, "246810", 1000), NK);
        assert_eq!(lock.failures(), 0);
    }

    #[test]
    fn wrong_attempts_count_persist_and_back_off() {
        let d = dir("backoff");
        let mut lock = AppLock::open(&d).unwrap();
        lock.set(SecretKind::Pin, "246810", &NK).unwrap();
        let mut now = 1_000_000;
        for i in 1..=BACKOFF_AFTER {
            match lock.attempt("000000", now).unwrap() {
                Attempt::Wrong { failures, erase } => {
                    assert_eq!(failures, i);
                    assert!(!erase);
                }
                other => panic!("{other:?}"),
            }
            now += 1;
        }
        let mut lock = AppLock::open(&d).unwrap();
        assert!(
            matches!(lock.attempt("246810", now).unwrap(), Attempt::Wait(w) if w > 0 && w <= 30)
        );
        now += 31;
        assert_eq!(unlock_key(&mut lock, "246810", now), NK);
        assert_eq!(wait_for(5), 30);
        assert_eq!(wait_for(6), 60);
        assert_eq!(wait_for(30), 3600);
        assert_eq!(describe_wait(30), "30 seconds");
        assert_eq!(describe_wait(240), "4 minutes");
    }

    #[test]
    fn a_clock_set_backwards_restarts_the_wait_from_then() {
        let d = dir("clock");
        let mut lock = AppLock::open(&d).unwrap();
        lock.set(SecretKind::Pin, "246810", &NK).unwrap();
        for i in 0..BACKOFF_AFTER {
            lock.attempt("000000", 1_000_000 + i64::from(i)).unwrap();
        }
        // Clock goes back a day: the 30 s wait runs from the new "now",
        // not from a moment a day in the future.
        let back = 1_000_000 - 86_400;
        assert!(matches!(
            lock.attempt("246810", back).unwrap(),
            Attempt::Wait(30)
        ));
        assert_eq!(unlock_key(&mut lock, "246810", back + 31), NK);
    }

    #[test]
    fn settings_checks_are_counted_and_backed_off_too() {
        let d = dir("settings-count");
        let mut lock = AppLock::open(&d).unwrap();
        lock.set(SecretKind::Pin, "246810", &NK).unwrap();
        for i in 0..BACKOFF_AFTER {
            assert!(
                lock.set_duress("000000", "135791", 100 + i64::from(i))
                    .is_err()
            );
        }
        assert_eq!(lock.failures(), BACKOFF_AFTER);
        let err = lock.set_duress("246810", "135791", 106).unwrap_err();
        assert!(err.to_string().contains("Try again"), "{err}");
        assert!(lock.set_duress("246810", "135791", 200).is_ok());
        assert_eq!(lock.failures(), 0);
    }

    #[test]
    fn erase_after_ten_only_when_turned_on() {
        let d = dir("erase");
        let mut lock = AppLock::open(&d).unwrap();
        lock.set(SecretKind::Pin, "246810", &NK).unwrap();
        lock.set_erase_after_failures(true).unwrap();
        let mut now = 0_i64;
        let mut last = None;
        for _ in 0..ERASE_AFTER {
            now += 10_000;
            last = Some(lock.attempt("111111", now).unwrap());
        }
        assert!(matches!(
            last,
            Some(Attempt::Wrong {
                failures: 10,
                erase: true
            })
        ));
    }

    #[test]
    fn duress_is_recognised_resets_the_counter_and_differs_from_the_real_one() {
        let d = dir("duress");
        let mut lock = AppLock::open(&d).unwrap();
        lock.set(SecretKind::Pin, "246810", &NK).unwrap();
        assert!(lock.set_duress("246810", "246810", 1).is_err());
        assert!(
            lock.set_duress("999999", "135791", 2).is_err(),
            "needs the real PIN"
        );
        lock.set_duress("246810", "135791", 3).unwrap();
        assert!(lock.has_duress());
        lock.attempt("000000", 4).unwrap();
        assert!(matches!(
            lock.attempt("135791", 5).unwrap(),
            Attempt::Duress
        ));
        assert_eq!(lock.failures(), 0);
        assert!(
            lock.change("246810", SecretKind::Password, "a long one", 6)
                .is_err()
        );
        assert!(lock.change("246810", SecretKind::Pin, "135791", 7).is_err());
    }

    #[test]
    fn change_and_remove_keep_the_same_notes_key() {
        let d = dir("change");
        let mut lock = AppLock::open(&d).unwrap();
        lock.set(SecretKind::Pin, "246810", &NK).unwrap();
        lock.change("246810", SecretKind::Password, "correct horse", 1)
            .unwrap();
        let mut lock = AppLock::open(&d).unwrap();
        assert!(matches!(
            lock.attempt("246810", 2).unwrap(),
            Attempt::Wrong { .. }
        ));
        assert_eq!(unlock_key(&mut lock, "correct horse", 3), NK);
        assert_eq!(*lock.begin_remove("correct horse", 4).unwrap(), NK);
        assert!(lock.is_set(), "nothing removed until finish_remove");
        lock.finish_remove().unwrap();
        assert!(!d.join(FILE_NAME).exists());
        assert!(!AppLock::open(&d).unwrap().is_set());
    }

    #[test]
    fn a_damaged_lock_file_is_an_error_not_unlocked() {
        let d = dir("damaged");
        std::fs::write(d.join(FILE_NAME), b"{not json").unwrap();
        assert!(AppLock::open(&d).is_err());
    }
}
