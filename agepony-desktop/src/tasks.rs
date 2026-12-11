//! Background worker.
//!
//! egui redraws on one thread and must never block. Every encrypt or decrypt
//! runs on a worker; the UI keeps the receiving end of a channel and drains it
//! once per frame.
//!
//! ```text
//! UI thread                     Worker thread
//! ---------                     -------------
//! spawn(Job)  ─────────────►    for each file:
//!                                 open, stream through age, rename on success
//! drain()     ◄─────────────    Started(path) / Progress(f32)
//! drain()     ◄─────────────    FileDone(path) | FileFailed(path, why)
//! drain()     ◄─────────────    Finished
//! ```
//!
//! Note what is *not* here: no `Arc<Mutex<AppState>>`. The job owns everything
//! it needs, because it was moved in. That is the ownership model doing its
//! job, and it is the main thing that feels different from `@Published`.
//!
//! **One bad file does not stop the batch.** A failure is recorded and the
//! worker moves on; cancellation stops everything. Aborting ten files because
//! the third was unreadable would be the wrong trade.

use crate::i18n::{err, t, tf, tn};
use age::secrecy::SecretString;
use agepony_core::archive::tar;
use agepony_core::decrypt::{HiddenName, SignatureCheck, With, decrypt_file_named, restore_name};
use agepony_core::encrypt::{
    To, encrypt_bytes_to_file, encrypt_bytes_to_file_hiding, encrypt_file, encrypt_file_hiding,
    unique_path,
};
use agepony_core::recipient::Parsed;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, TryRecvError, channel};

/// How the batch should be protected.
pub enum Lock {
    /// To parsed recipients.
    Recipients(Vec<Parsed>),
    /// To a passphrase.
    Passphrase(SecretString),
}

/// A signing key to sign with while encrypting (3.0.0). The key file is
/// loaded on the worker: a protected one costs a deliberately slow scrypt.
pub struct SignKey {
    /// The key's file in the signing store.
    pub path: PathBuf,
    /// Unlocks it, if it is protected.
    pub passphrase: Option<SecretString>,
}

impl SignKey {
    /// Load the OpenSSH private key text.
    ///
    /// # Errors
    ///
    /// A missing file, or a wrong or missing passphrase.
    pub fn load(&self) -> agepony_core::Result<zeroize::Zeroizing<String>> {
        agepony_core::identity::load_text_maybe_encrypted(&self.path, self.passphrase.as_ref())
    }
}

/// The name a multi-file archive has on the inside, and gets back on decrypt
/// when its outer name was hidden.
const BUNDLE_NAME: &str = "bundle.tar";

/// What the worker is being asked to do.
pub enum Job {
    /// Encrypt every file in `inputs`.
    Encrypt {
        /// Source files.
        inputs: Vec<PathBuf>,
        /// Recipients or a passphrase.
        lock: Lock,
        /// ASCII armor the output.
        armor: bool,
        /// Sign each file too.
        sign: Option<SignKey>,
        /// Hide file name: `Some` when the switch is on, holding the outer
        /// name the user typed (blank for a random one). Each output is
        /// written under that name instead of `<input>.age`, and the real
        /// name goes inside the encrypted file.
        hide_name: Option<String>,
    },
    /// Bundle every file in `inputs` into one compact-USTAR archive and encrypt
    /// that to a single `.tar.age`, so a set of files travels as one file.
    EncryptBundle {
        /// Source files, in archive order.
        inputs: Vec<PathBuf>,
        /// Recipients or a passphrase.
        lock: Lock,
        /// ASCII armor the output.
        armor: bool,
        /// The `.tar.age` to write.
        output: PathBuf,
        /// Sign the bundle too.
        sign: Option<SignKey>,
        /// Hide file name, as for [`Job::Encrypt`]: the archive's own name
        /// (`bundle.tar`) goes inside and the outer name gives nothing away.
        hide_name: Option<String>,
    },
    /// Decrypt every file in `inputs`.
    Decrypt {
        /// Source files.
        inputs: Vec<PathBuf>,
        /// Identity files to try, or a passphrase.
        unlock: Unlock,
        /// Unpack a decrypted folder archive into a new folder next to it,
        /// instead of leaving the `.tar`.
        unpack: bool,
    },
    /// Re-encrypt every file in `inputs` to `target`, into `dest_dir` — the
    /// "upgrade to quantum-safe" batch. Originals are left untouched.
    Migrate {
        /// Source `.age` files.
        inputs: Vec<PathBuf>,
        /// The target recipient string (a post-quantum `age1pq1…`).
        target: String,
        /// Identity files to decrypt the inputs with.
        identity_files: Vec<PathBuf>,
        /// A shared passphrase for passphrase-encrypted inputs.
        passphrase: Option<SecretString>,
        /// Where the re-encrypted copies are written.
        dest_dir: PathBuf,
        /// The folder the inputs were found under, when a whole folder was
        /// picked: each copy keeps its path relative to it.
        root: Option<PathBuf>,
    },
}

/// How a decrypt batch should be unlocked.
pub enum Unlock {
    /// Identity files, with an optional passphrase for any that are protected.
    Identities {
        /// Files to load.
        files: Vec<PathBuf>,
        /// Unlocks any of them that are passphrase protected. Loading happens
        /// on the worker, not the UI thread, because scrypt is deliberately
        /// slow — that is the point of it — and a second of frozen window is
        /// exactly what egui punishes you for.
        passphrase: Option<SecretString>,
    },
    /// A passphrase-encrypted file, no identity involved.
    Passphrase(SecretString),
}

/// What the worker reports back.
enum Update {
    Started(PathBuf),
    /// Progress through the CURRENT file, 0..1. The worker does not know or
    /// care about the batch; `Running::drain` turns this into an overall
    /// fraction, and the per-row display uses it as it is.
    Progress(f32),
    /// Input that finished, and where its output landed. Both ends, because
    /// the queue keys rows by input and the reveal button wants the output.
    /// A decrypt also carries what its signature turned out to be, and a
    /// note when there is something to say about a finished file that is not
    /// a failure (its hidden name could not be read).
    FileDone(PathBuf, PathBuf, Option<SignatureCheck>, Option<String>),
    FileFailed(PathBuf, String),
    Finished,
}

/// One finished file.
pub struct Outcome {
    /// The input it came from. This is the key the queue looks rows up by.
    pub input: PathBuf,
    /// Where the output landed.
    pub output: PathBuf,
    /// For a decrypt: the signature check.
    pub signature: Option<SignatureCheck>,
    /// Something to tell the user about a file that did finish.
    pub note: Option<String>,
}

/// A running (or finished) batch.
pub struct Running {
    rx: Receiver<Update>,
    cancel: Arc<AtomicBool>,
    total: usize,
    /// Overall fraction complete across the whole batch.
    pub progress: f32,
    /// Fraction complete of the file in `current`, 0..1.
    pub file_progress: f32,
    /// The file currently being worked on.
    pub current: Option<PathBuf>,
    /// Outputs written so far.
    pub done: Vec<Outcome>,
    /// Inputs that failed, with why.
    pub failed: Vec<(PathBuf, String)>,
    /// Whether the batch has stopped.
    pub finished: bool,
}

impl Running {
    /// Ask the worker to stop at the next chunk boundary.
    pub fn cancel(&self) {
        self.cancel.store(true, Ordering::Relaxed);
    }

    /// Whether work is still in flight.
    #[must_use]
    pub fn in_flight(&self) -> bool {
        !self.finished
    }

    /// How many files were queued.
    #[must_use]
    pub fn total(&self) -> usize {
        self.total
    }

    /// A one-line summary once finished.
    #[must_use]
    pub fn summary(&self) -> String {
        summarise(self.done.len(), self.failed.len())
    }

    /// Drain everything the worker has sent since the last frame.
    ///
    /// Returns `true` if anything changed, which is the cue to repaint.
    pub fn drain(&mut self) -> bool {
        let mut changed = false;
        loop {
            match self.rx.try_recv() {
                Ok(Update::Started(p)) => {
                    self.current = Some(p);
                    self.file_progress = 0.0;
                    changed = true;
                }
                Ok(Update::Progress(f)) => {
                    self.file_progress = f;
                    self.progress = overall(self.done.len() + self.failed.len(), f, self.total);
                    changed = true;
                }
                Ok(Update::FileDone(input, output, signature, note)) => {
                    self.done.push(Outcome {
                        input,
                        output,
                        signature,
                        note,
                    });
                    self.file_progress = 0.0;
                    self.progress = overall(self.done.len() + self.failed.len(), 0.0, self.total);
                    changed = true;
                }
                Ok(Update::FileFailed(input, why)) => {
                    self.failed.push((input, why));
                    self.file_progress = 0.0;
                    self.progress = overall(self.done.len() + self.failed.len(), 0.0, self.total);
                    changed = true;
                }
                Ok(Update::Finished) => {
                    self.finished = true;
                    self.current = None;
                    self.progress = 1.0;
                    changed = true;
                }
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => {
                    if !self.finished {
                        self.finished = true;
                        self.failed
                            .push((PathBuf::new(), t("worker stopped unexpectedly").to_owned()));
                        changed = true;
                    }
                    break;
                }
            }
        }
        changed
    }
}

/// The batch summary line. Free-standing so it can be tested without a worker.
#[must_use]
pub fn summarise(written: usize, failed: usize) -> String {
    match (written, failed) {
        (0, 0) => t("Nothing to do").to_owned(),
        (n, 0) => tn(n, "{0} file written", "{0} files written"),
        (0, 1) => t("Failed").to_owned(),
        (0, f) => tf("All {0} files failed", &[&f]),
        (n, f) => tf("{0} written, {1} failed", &[&n, &f]),
    }
}

/// Spawn `job` on a worker thread.
///
/// `repaint` is called whenever the worker sends an update, so egui wakes
/// instead of waiting for the next input event.
pub fn spawn(job: Job, repaint: impl Fn() + Send + 'static) -> Running {
    let (tx, rx) = channel();
    let cancel = Arc::new(AtomicBool::new(false));
    let worker_cancel = Arc::clone(&cancel);

    let total = match &job {
        Job::Encrypt { inputs, .. }
        | Job::Decrypt { inputs, .. }
        | Job::EncryptBundle { inputs, .. }
        | Job::Migrate { inputs, .. } => inputs.len(),
    };

    std::thread::spawn(move || {
        let send = |u: Update| {
            let ok = tx.send(u).is_ok();
            repaint();
            ok
        };

        match job {
            Job::Encrypt {
                inputs,
                lock,
                armor,
                sign,
                hide_name,
            } => {
                let key = match sign.as_ref().map(SignKey::load).transpose() {
                    Ok(k) => k,
                    Err(e) => {
                        for input in &inputs {
                            let _ = send(Update::FileFailed(
                                input.clone(),
                                tf("could not unlock the signing key: {0}", &[&err(&e)]),
                            ));
                        }
                        let _ = send(Update::Finished);
                        return;
                    }
                };
                for (index, input) in inputs.iter().enumerate() {
                    if worker_cancel.load(Ordering::Relaxed) {
                        break;
                    }
                    let _ = send(Update::Started(input.clone()));

                    // A folder goes out as one archive with its layout kept.
                    let folder = if input.is_dir() {
                        match agepony_core::folder::plan(input) {
                            Ok(plan) => Some(plan),
                            Err(e) => {
                                let _ = send(Update::FileFailed(input.clone(), err(&e)));
                                continue;
                            }
                        }
                    } else {
                        None
                    };
                    let real_name = match &folder {
                        Some(plan) => plan.archive_name(),
                        None => input.file_name().map_or_else(
                            || "file".to_owned(),
                            |n| n.to_string_lossy().into_owned(),
                        ),
                    };
                    let output = match &hide_name {
                        None => {
                            let mut output = input.clone().into_os_string();
                            output.push(if folder.is_some() { ".tar.age" } else { ".age" });
                            unique_path(Path::new(&output))
                        }
                        Some(custom) => {
                            // A typed name is numbered in pick order when it
                            // has to serve more than one file.
                            let number = (inputs.len() > 1).then_some(index + 1);
                            match agepony_core::naming::outer_name(Some(custom), number) {
                                Ok(name) => {
                                    let dir = input.parent().unwrap_or_else(|| Path::new("."));
                                    unique_path(&dir.join(name))
                                }
                                Err(e) => {
                                    let _ = send(Update::FileFailed(input.clone(), err(&e)));
                                    continue;
                                }
                            }
                        }
                    };

                    let to = match &lock {
                        Lock::Recipients(r) => To::Recipients(r),
                        Lock::Passphrase(p) => To::Passphrase(p.clone()),
                    };

                    let mut on_progress = file_progress(&tx, &worker_cancel);
                    if let Some(plan) = &folder {
                        let hide = hide_name.as_ref().map(|_| real_name.as_str());
                        let result = encrypt_folder(
                            plan,
                            &output,
                            &lock,
                            armor,
                            key.as_deref().map(String::as_str),
                            hide,
                            &mut on_progress,
                        );
                        let _ = match result {
                            Ok(()) => send(Update::FileDone(
                                input.clone(),
                                output.clone(),
                                None,
                                skipped_note(plan),
                            )),
                            Err(e) => send(Update::FileFailed(input.clone(), err(&e))),
                        };
                        continue;
                    }
                    let result = match (&key, &lock) {
                        (None, _) if hide_name.is_some() => encrypt_file_hiding(
                            input,
                            &output,
                            to,
                            armor,
                            &real_name,
                            &mut on_progress,
                        ),
                        (None, _) => encrypt_file(input, &output, to, armor, &mut on_progress),
                        (Some(k), Lock::Recipients(r)) => {
                            let signer =
                                |m: &[u8], ns: &str| agepony_core::signing::sign_detached(k, m, ns);
                            agepony_core::signed::encrypt_file_named(
                                input,
                                &output,
                                r,
                                armor,
                                &signer,
                                hide_name.as_ref().map(|_| real_name.as_str()),
                                &mut on_progress,
                            )
                        }
                        (Some(k), Lock::Passphrase(p)) => {
                            let signer =
                                |m: &[u8], ns: &str| agepony_core::signing::sign_detached(k, m, ns);
                            // The signed bundle records the name already, so
                            // hiding it only changes the outer name.
                            agepony_core::signed::encrypt_file_passphrase(
                                input,
                                &output,
                                p.clone(),
                                &real_name,
                                armor,
                                &signer,
                                &mut on_progress,
                            )
                        }
                    };
                    report(&send, input, &output, result);
                }
            }
            Job::EncryptBundle {
                inputs,
                lock,
                armor,
                output,
                sign,
                hide_name,
            } => {
                let _ = send(Update::Started(output.clone()));

                // Build the tar in memory. A set chosen to travel together is
                // modest; the ciphertext still streams to disk.
                let mut entries: Vec<tar::Entry> = Vec::new();
                let mut used: std::collections::HashSet<String> = std::collections::HashSet::new();
                let mut read_error = None;
                for input in &inputs {
                    match std::fs::read(input) {
                        Ok(data) => entries.push(tar::Entry {
                            name: unique_entry_name(input, &mut used),
                            data,
                        }),
                        Err(e) => {
                            read_error =
                                Some(tf("could not read {0}: {1}", &[&input.display(), &e]));
                            break;
                        }
                    }
                }

                let result = if let Some(why) = read_error {
                    Err(why)
                } else {
                    tar::create(&entries)
                        .map_err(|e| err(&e))
                        .and_then(|tarball| {
                            let tarball = zeroize::Zeroizing::new(tarball);
                            let out = match &hide_name {
                                None => unique_path(&output),
                                Some(custom) => {
                                    let name = agepony_core::naming::outer_name(Some(custom), None)
                                        .map_err(|e| err(&e))?;
                                    let dir = output.parent().unwrap_or_else(|| Path::new("."));
                                    unique_path(&dir.join(name))
                                }
                            };
                            let hiding = hide_name.is_some();
                            if let Some(sign) = &sign {
                                return sign_bundle(&tarball, &out, &lock, armor, sign, hiding);
                            }
                            let to = match &lock {
                                Lock::Recipients(r) => To::Recipients(r),
                                Lock::Passphrase(p) => To::Passphrase(p.clone()),
                            };
                            let mut on_progress = file_progress(&tx, &worker_cancel);
                            if hiding {
                                encrypt_bytes_to_file_hiding(
                                    &tarball,
                                    &out,
                                    to,
                                    armor,
                                    BUNDLE_NAME,
                                    &mut on_progress,
                                )
                            } else {
                                encrypt_bytes_to_file(&tarball, &out, to, armor, &mut on_progress)
                            }
                            .map(|()| out)
                            .map_err(|e| err(&e))
                        })
                };

                // Resolve every contributing row to the one bundle output.
                match result {
                    Ok(out) => {
                        for input in &inputs {
                            let _ = send(Update::FileDone(input.clone(), out.clone(), None, None));
                        }
                    }
                    Err(why) => {
                        for input in &inputs {
                            let _ = send(Update::FileFailed(input.clone(), why.clone()));
                        }
                    }
                }
            }
            Job::Decrypt {
                inputs,
                unlock,
                unpack,
            } => {
                // Load identities once for the whole batch. scrypt on an
                // encrypted identity file is slow by design; doing it per file
                // would multiply that by the queue length for no reason.
                let identities = match &unlock {
                    Unlock::Identities { files, passphrase } => {
                        let mut loaded: Vec<Box<dyn age::Identity + Send + Sync>> = Vec::new();
                        let mut failure = None;
                        for f in files {
                            match agepony_core::identity::load_file_maybe_encrypted(
                                f,
                                passphrase.as_ref(),
                            ) {
                                Ok(mut v) => loaded.append(&mut v),
                                Err(e) => failure = Some(e),
                            }
                        }
                        if loaded.is_empty() {
                            let why = failure
                                .map_or_else(|| t("no identities found").to_owned(), |e| err(&e));
                            for input in &inputs {
                                let _ = send(Update::FileFailed(input.clone(), why.clone()));
                            }
                            let _ = send(Update::Finished);
                            return;
                        }
                        Some(loaded)
                    }
                    Unlock::Passphrase(_) => None,
                };

                for input in &inputs {
                    if worker_cancel.load(Ordering::Relaxed) {
                        break;
                    }
                    let _ = send(Update::Started(input.clone()));

                    let output = unique_path(&agepony_core::decrypt::default_output_path(input));
                    let with = match (&identities, &unlock) {
                        (Some(ids), _) => With::Identities(ids),
                        (None, Unlock::Passphrase(p)) => With::Passphrase(p.clone()),
                        (None, Unlock::Identities { .. }) => unreachable!("handled above"),
                    };

                    let mut on_progress = file_progress(&tx, &worker_cancel);
                    let _ = match decrypt_file_named(input, &output, with, &mut on_progress) {
                        Ok(got) => {
                            // A file that hid its name goes back under it. A
                            // name that cannot be read or used is a note on a
                            // finished decrypt, never a failure.
                            let (landed, note) = match got.name {
                                HiddenName::None => (output.clone(), None),
                                HiddenName::Found(name) => (restore_name(&output, &name), None),
                                HiddenName::Unreadable(why) => (
                                    output.clone(),
                                    Some(tf(
                                        "Decrypted. The file hides its real name, and it could \
                                         not be read ({0}), so it was saved under this name.",
                                        &[&why],
                                    )),
                                ),
                            };
                            let (landed, note) = if unpack {
                                unpack_if_archive(landed, note, &got.signature, &worker_cancel)
                            } else {
                                (landed, note)
                            };
                            send(Update::FileDone(
                                input.clone(),
                                landed,
                                Some(got.signature),
                                note,
                            ))
                        }
                        Err(e) => send(Update::FileFailed(input.clone(), err(&e))),
                    };
                }
            }
            Job::Migrate {
                inputs,
                target,
                identity_files,
                passphrase,
                dest_dir,
                root,
            } => {
                let target = match agepony_core::recipient::parse(&target) {
                    Ok(t) => t,
                    Err(e) => {
                        for input in &inputs {
                            let _ = send(Update::FileFailed(input.clone(), err(&e)));
                        }
                        let _ = send(Update::Finished);
                        return;
                    }
                };
                // Load the unprotected identities once; scrypt on a protected
                // identity per file would be pointless work, and the flow uses
                // the shared passphrase for passphrase-encrypted inputs instead.
                let mut identities: Vec<Box<dyn age::Identity + Send + Sync>> = Vec::new();
                for f in &identity_files {
                    if let Ok(mut v) = agepony_core::identity::load_file_maybe_encrypted(f, None) {
                        identities.append(&mut v);
                    }
                }

                for input in &inputs {
                    if worker_cancel.load(Ordering::Relaxed) {
                        break;
                    }
                    let _ = send(Update::Started(input.clone()));
                    // Under a picked folder the copy keeps its place: the
                    // same subfolders are made in the destination.
                    let relative = root
                        .as_ref()
                        .and_then(|r| input.strip_prefix(r).ok())
                        .map_or_else(
                            || PathBuf::from(input.file_name().unwrap_or_default()),
                            Path::to_path_buf,
                        );
                    let out = unique_path(&dest_dir.join(relative));
                    let result =
                        std::fs::read(input)
                            .map_err(|e| e.to_string())
                            .and_then(|bytes| {
                                if let Some(parent) = out.parent() {
                                    std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
                                }
                                agepony_core::migrate::reencrypt_to_file(
                                    &bytes,
                                    &identities,
                                    passphrase.as_ref(),
                                    &target,
                                    &out,
                                )
                                .map_err(|e| err(&e))
                            });
                    let _ = match result {
                        Ok(was_signed) => send(Update::FileDone(
                            input.clone(),
                            out,
                            None,
                            was_signed.then(|| {
                                t("The original was signed. The upgraded copy is not: only \
                                         the signer can sign it again.")
                                .to_owned()
                            }),
                        )),
                        Err(why) => send(Update::FileFailed(input.clone(), why)),
                    };
                }
            }
        }

        let _ = send(Update::Finished);
    });

    Running {
        rx,
        cancel,
        total,
        progress: 0.0,
        file_progress: 0.0,
        current: None,
        done: Vec::new(),
        failed: Vec::new(),
        finished: false,
    }
}

/// The whole batch's fraction, from how many files are settled and how far the
/// current one has got. Free-standing so it can be tested without a worker.
#[must_use]
pub fn overall(settled: usize, file_fraction: f32, total: usize) -> f32 {
    if total == 0 {
        return 1.0;
    }
    #[allow(clippy::cast_precision_loss)]
    let raw = (settled as f32 + file_fraction.clamp(0.0, 1.0)) / total as f32;
    raw.clamp(0.0, 1.0)
}

/// One file's 0..1 progress, throttled to whole percents. A 4 GB file at
/// 64 KiB a chunk is ~65k callbacks; sending each one would spend more time in
/// the channel than in ChaCha20.
fn file_progress<'a>(
    tx: &'a std::sync::mpsc::Sender<Update>,
    cancel: &'a Arc<AtomicBool>,
) -> impl FnMut(f32) -> bool + 'a {
    let mut last_pct: i32 = -1;
    move |f: f32| {
        if cancel.load(Ordering::Relaxed) {
            return false;
        }
        #[allow(clippy::cast_possible_truncation)]
        let pct = (f * 100.0) as i32;
        if pct != last_pct {
            last_pct = pct;
            return tx.send(Update::Progress(f)).is_ok();
        }
        true
    }
}

/// Encrypt a folder as one archive, streamed straight into the encryptor so
/// the tar never exists on disk in the clear.
fn encrypt_folder(
    plan: &agepony_core::folder::Plan,
    output: &Path,
    lock: &Lock,
    armor: bool,
    key: Option<&str>,
    hide_name: Option<&str>,
    on_progress: agepony_core::ProgressFn<'_>,
) -> agepony_core::Result<()> {
    use agepony_core::folder::ArchiveReader;
    let total = plan.archive_len()?;
    match (key, lock) {
        (None, _) => {
            let to = match lock {
                Lock::Recipients(r) => To::Recipients(r),
                Lock::Passphrase(p) => To::Passphrase(p.clone()),
            };
            agepony_core::encrypt::encrypt_stream(
                &mut ArchiveReader::new(plan),
                total,
                output,
                to,
                armor,
                hide_name,
                on_progress,
            )
        }
        (Some(k), lock) => {
            let signer = |m: &[u8], ns: &str| agepony_core::signing::sign_detached(k, m, ns);
            let open = || -> agepony_core::Result<Box<dyn std::io::Read + '_>> {
                Ok(Box::new(ArchiveReader::new(plan)))
            };
            match lock {
                Lock::Recipients(r) => agepony_core::signed::encrypt_stream_named(
                    &open,
                    total,
                    output,
                    r,
                    armor,
                    &signer,
                    hide_name,
                    on_progress,
                ),
                Lock::Passphrase(p) => agepony_core::signed::encrypt_stream_passphrase(
                    &open,
                    total,
                    output,
                    p.clone(),
                    &plan.archive_name(),
                    armor,
                    &signer,
                    on_progress,
                ),
            }
        }
    }
}

/// What a folder walk left out, for the row.
fn skipped_note(plan: &agepony_core::folder::Plan) -> Option<String> {
    if plan.skipped.is_empty() {
        return None;
    }
    let shown: Vec<&str> = plan.skipped.iter().take(5).map(String::as_str).collect();
    let more = plan.skipped.len().saturating_sub(shown.len());
    let list = shown.join(", ");
    Some(if more > 0 {
        tf(
            "Left out, because they are links or special files: {0} and {1} more.",
            &[&list, &more],
        )
    } else {
        tf(
            "Left out, because they are links or special files: {0}.",
            &[&list],
        )
    })
}

/// After a decrypt: when what landed is an archive, unpack it into a new
/// folder beside it and remove the `.tar` this job just wrote. Anything that
/// stops the unpack leaves the `.tar` in place with a note; a decrypt that
/// finished is never turned into a failure.
fn unpack_if_archive(
    landed: PathBuf,
    note: Option<String>,
    signature: &SignatureCheck,
    cancel: &AtomicBool,
) -> (PathBuf, Option<String>) {
    if !agepony_core::folder::is_archive_file(&landed) {
        return (landed, note);
    }
    // A signature that did not hold: keep the archive as one file, so nothing
    // from an unverified sender is spread into a folder.
    let failed = match signature {
        SignatureCheck::Unsigned => false,
        SignatureCheck::Unreadable(_) => true,
        SignatureCheck::Checked { verdict, .. } => !verdict.valid,
    };
    if failed {
        return (
            landed,
            Some(
                t("Saved as one .tar file and not unpacked, because its signature did not verify.")
                    .to_owned(),
            ),
        );
    }
    let dest = landed
        .parent()
        .map_or_else(|| PathBuf::from("."), Path::to_path_buf);
    let name = landed.file_name().map_or_else(
        || "archive".to_owned(),
        |n| n.to_string_lossy().into_owned(),
    );
    let loose = name.strip_suffix(".tar").unwrap_or(&name).to_owned();
    let unpacked = std::fs::File::open(&landed)
        .map_err(|e| e.to_string())
        .and_then(|f| {
            let mut reader = std::io::BufReader::with_capacity(agepony_core::CHUNK, f);
            agepony_core::folder::unpack(&mut reader, &dest, &loose, &mut |_| {
                !cancel.load(Ordering::Relaxed)
            })
            .map_err(|e| err(&e))
        });
    match unpacked {
        Ok(done) => {
            let _ = std::fs::remove_file(&landed);
            let first = done.roots.first().cloned().unwrap_or(landed);
            let note = if done.roots.len() > 1 {
                Some(tf(
                    "Unpacked into {0} folders, {1} files.",
                    &[&done.roots.len(), &done.files],
                ))
            } else {
                Some(tf("Unpacked, {0} files.", &[&done.files]))
            };
            (first, note)
        }
        Err(why) => (
            landed,
            Some(tf(
                "Decrypted and saved as one .tar file. It could not be unpacked: {0}",
                &[&why],
            )),
        ),
    }
}

/// The tar entry name for `input`: its file name, made unique within the archive
/// by inserting ` (2)` before the extension if the name is already taken, so two
/// files that share a basename do not clobber each other on extraction.
fn unique_entry_name(input: &Path, used: &mut std::collections::HashSet<String>) -> String {
    let base = input
        .file_name()
        .map_or_else(|| "file".to_owned(), |n| n.to_string_lossy().into_owned());
    if used.insert(base.clone()) {
        return base;
    }
    let (stem, ext) = match base.find('.') {
        Some(i) if i > 0 => (&base[..i], &base[i..]),
        _ => (base.as_str(), ""),
    };
    for n in 2..10_000 {
        let candidate = format!("{stem} ({n}){ext}");
        if used.insert(candidate.clone()) {
            return candidate;
        }
    }
    base
}

fn report(
    send: &impl Fn(Update) -> bool,
    input: &Path,
    output: &Path,
    result: agepony_core::Result<()>,
) {
    let _ = match result {
        Ok(()) => send(Update::FileDone(
            input.to_path_buf(),
            output.to_path_buf(),
            None,
            None,
        )),
        Err(e) => send(Update::FileFailed(input.to_path_buf(), err(&e))),
    };
}

/// Encrypt an in-memory bundle tar, signed, and write it to `out`.
fn sign_bundle(
    tarball: &[u8],
    out: &Path,
    lock: &Lock,
    armor: bool,
    sign: &SignKey,
    hiding: bool,
) -> Result<PathBuf, String> {
    let key = sign
        .load()
        .map_err(|e| tf("could not unlock the signing key: {0}", &[&err(&e)]))?;
    let signer = |m: &[u8], ns: &str| agepony_core::signing::sign_detached(&key, m, ns);
    let bytes = match lock {
        Lock::Recipients(r) => agepony_core::signed::encrypt_bytes_named(
            tarball,
            r,
            armor,
            &signer,
            hiding.then_some(BUNDLE_NAME),
        ),
        Lock::Passphrase(p) => agepony_core::signed::encrypt_bytes_passphrase(
            tarball,
            p.clone(),
            BUNDLE_NAME,
            armor,
            &signer,
        ),
    }
    .map_err(|e| err(&e))?;
    // A sibling temp file renamed into place, so a failed write leaves nothing
    // that looks like a finished bundle.
    let name = out
        .file_name()
        .map_or_else(|| "bundle".to_owned(), |n| n.to_string_lossy().into_owned());
    let tmp = out.with_file_name(format!(".{name}.agepony-partial"));
    std::fs::write(&tmp, &bytes)
        .and_then(|()| std::fs::rename(&tmp, out))
        .map_err(|e| {
            let _ = std::fs::remove_file(&tmp);
            e.to_string()
        })?;
    Ok(out.to_path_buf())
}

/// Open the OS file manager with `path` selected.
pub fn reveal(path: &Path) {
    let dir = path.parent().unwrap_or(path);
    #[cfg(target_os = "macos")]
    let _ = std::process::Command::new("open")
        .arg("-R")
        .arg(path)
        .spawn();
    #[cfg(target_os = "windows")]
    let _ = std::process::Command::new("explorer")
        .arg(format!("/select,{}", path.display()))
        .spawn();
    #[cfg(all(unix, not(target_os = "macos")))]
    let _ = std::process::Command::new("xdg-open").arg(dir).spawn();
    let _ = dir;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn overall_progress_walks_the_batch_monotonically() {
        // Empty batch is complete, not NaN: this is the 0/0 case again.
        assert!((overall(0, 0.0, 0) - 1.0).abs() < f32::EPSILON);
        // Second file of four, half done: 1.5/4.
        assert!((overall(1, 0.5, 4) - 0.375).abs() < 1e-6);
        // A rogue per-file fraction cannot push the batch past 1.
        assert!(overall(3, 7.0, 4) <= 1.0);
        assert!(overall(9, 0.0, 4) <= 1.0);
    }

    #[test]
    fn the_summary_reads_naturally_at_every_count() {
        assert_eq!(summarise(0, 0), "Nothing to do");
        assert_eq!(summarise(1, 0), "1 file written");
        assert_eq!(summarise(7, 0), "7 files written");
        assert_eq!(summarise(0, 1), "Failed");
        assert_eq!(summarise(0, 4), "All 4 files failed");
        // Partial failure has to be visible: a batch that says "3 files
        // written" while silently dropping two is the worst outcome here.
        assert_eq!(summarise(3, 2), "3 written, 2 failed");
    }

    fn wait(mut running: Running) -> Running {
        for _ in 0..3000 {
            running.drain();
            if running.finished {
                return running;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        panic!("the job did not finish");
    }

    fn names(dir: &Path) -> Vec<String> {
        let mut v: Vec<String> = std::fs::read_dir(dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        v.sort();
        v
    }

    /// The Files screen's two jobs, end to end: a batch encrypted with Hide
    /// file name on and a typed name is numbered in pick order, and decrypting
    /// the batch puts every real name back without replacing the originals.
    #[test]
    fn a_hidden_name_batch_is_numbered_and_restored() {
        let dir = std::env::temp_dir().join("agepony-tasks-hidden");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let a = dir.join("alpha.txt");
        let b = dir.join("beta.pdf");
        std::fs::write(&a, b"first").unwrap();
        std::fs::write(&b, b"second").unwrap();

        let id = age::x25519::Identity::generate();
        let id_file = dir.join("key.txt");
        {
            use age::secrecy::ExposeSecret as _;
            std::fs::write(&id_file, id.to_string().expose_secret()).unwrap();
        }
        let recipient = agepony_core::recipient::parse(&id.to_public().to_string()).unwrap();

        let done = wait(spawn(
            Job::Encrypt {
                inputs: vec![a.clone(), b.clone()],
                lock: Lock::Recipients(vec![recipient]),
                armor: false,
                sign: None,
                hide_name: Some("box".to_owned()),
            },
            || {},
        ));
        assert!(done.failed.is_empty(), "{:?}", done.failed);
        assert_eq!(done.done[0].output, dir.join("box-1.age"));
        assert_eq!(done.done[1].output, dir.join("box-2.age"));

        let opened = wait(spawn(
            Job::Decrypt {
                inputs: vec![dir.join("box-1.age"), dir.join("box-2.age")],
                unlock: Unlock::Identities {
                    files: vec![id_file],
                    passphrase: None,
                },
                unpack: false,
            },
            || {},
        ));
        assert!(opened.failed.is_empty(), "{:?}", opened.failed);
        assert_eq!(opened.done[0].output, dir.join("alpha (2).txt"));
        assert_eq!(opened.done[1].output, dir.join("beta (2).pdf"));
        assert!(opened.done.iter().all(|o| o.note.is_none()));
        assert_eq!(std::fs::read(dir.join("alpha (2).txt")).unwrap(), b"first");
        assert_eq!(std::fs::read(dir.join("beta (2).pdf")).unwrap(), b"second");
        assert_eq!(
            names(&dir),
            vec![
                "alpha (2).txt",
                "alpha.txt",
                "beta (2).pdf",
                "beta.pdf",
                "box-1.age",
                "box-2.age",
                "key.txt",
            ]
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// With the name left blank every file gets its own random outer name,
    /// and the archive job hides `bundle.tar` the same way.
    #[test]
    fn a_blank_hidden_name_is_random_for_files_and_for_the_archive() {
        let dir = std::env::temp_dir().join("agepony-tasks-hidden-random");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let a = dir.join("one.txt");
        let b = dir.join("two.txt");
        std::fs::write(&a, b"1").unwrap();
        std::fs::write(&b, b"2").unwrap();
        let pass = || SecretString::from("a passphrase for the test".to_owned());

        let done = wait(spawn(
            Job::EncryptBundle {
                inputs: vec![a.clone(), b.clone()],
                lock: Lock::Passphrase(pass()),
                armor: false,
                output: dir.join("bundle.tar.age"),
                sign: None,
                hide_name: Some(String::new()),
            },
            || {},
        ));
        assert!(done.failed.is_empty(), "{:?}", done.failed);
        let outer = done.done[0].output.clone();
        let outer_name = outer.file_name().unwrap().to_string_lossy().into_owned();
        assert_eq!(outer_name.len(), 16, "{outer_name}");
        assert!(outer_name.ends_with(".age") && !outer_name.contains("bundle"));

        let opened = wait(spawn(
            Job::Decrypt {
                inputs: vec![outer],
                unlock: Unlock::Passphrase(pass()),
                unpack: false,
            },
            || {},
        ));
        assert!(opened.failed.is_empty(), "{:?}", opened.failed);
        assert_eq!(opened.done[0].output, dir.join("bundle.tar"));
        let entries = tar::extract(&std::fs::read(dir.join("bundle.tar")).unwrap()).unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].name, "one.txt");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A folder goes out as one archive and comes back as a folder, signed or
    /// not, to a key or a passphrase, with or without its name hidden.
    #[test]
    fn a_folder_round_trips_through_encrypt_and_unpack() {
        let base = std::env::temp_dir().join("agepony-tasks-folder");
        let _ = std::fs::remove_dir_all(&base);
        let id = age::x25519::Identity::generate();
        let sign_dir = base.join("keys");
        std::fs::create_dir_all(&sign_dir).unwrap();
        let id_file = sign_dir.join("key.txt");
        {
            use age::secrecy::ExposeSecret as _;
            std::fs::write(&id_file, id.to_string().expose_secret()).unwrap();
        }
        let sign_key = sign_dir.join("signing");
        let generated = agepony_core::signing::mldsa::generate().unwrap();
        std::fs::write(&sign_key, &generated.secret).unwrap();
        let pass = || SecretString::from("a passphrase for folders".to_owned());

        for (case, passphrase, signed, hide) in [
            ("plain", false, false, false),
            ("signed", false, true, false),
            ("hidden", false, false, true),
            ("pass", true, false, false),
            ("pass-hidden", true, false, true),
            ("pass-signed", true, true, true),
        ] {
            let dir = base.join(case);
            let src = dir.join("Trip Photos");
            std::fs::create_dir_all(src.join("day one/raw")).unwrap();
            std::fs::create_dir_all(src.join("empty")).unwrap();
            std::fs::write(src.join("notes.txt"), b"notes").unwrap();
            std::fs::write(src.join("day one/a.jpg"), vec![7_u8; 70_000]).unwrap();
            std::fs::write(src.join("day one/raw/b.raw"), b"raw").unwrap();

            let lock = if passphrase {
                Lock::Passphrase(pass())
            } else {
                Lock::Recipients(vec![
                    agepony_core::recipient::parse(&id.to_public().to_string()).unwrap(),
                ])
            };
            let done = wait(spawn(
                Job::Encrypt {
                    inputs: vec![src.clone()],
                    lock,
                    armor: false,
                    sign: signed.then(|| SignKey {
                        path: sign_key.clone(),
                        passphrase: None,
                    }),
                    hide_name: hide.then(|| "sealed".to_owned()),
                },
                || {},
            ));
            assert!(done.failed.is_empty(), "{case}: {:?}", done.failed);
            let expect = if hide {
                "sealed.age"
            } else {
                "Trip Photos.tar.age"
            };
            assert_eq!(done.done[0].output, dir.join(expect), "{case}");

            // Decrypt somewhere the original is not, so the folder name is free.
            let out_dir = dir.join("received");
            std::fs::create_dir_all(&out_dir).unwrap();
            let moved = out_dir.join(expect);
            std::fs::rename(dir.join(expect), &moved).unwrap();
            let unlock = if passphrase {
                Unlock::Passphrase(pass())
            } else {
                Unlock::Identities {
                    files: vec![id_file.clone()],
                    passphrase: None,
                }
            };
            let opened = wait(spawn(
                Job::Decrypt {
                    inputs: vec![moved],
                    unlock,
                    unpack: true,
                },
                || {},
            ));
            assert!(opened.failed.is_empty(), "{case}: {:?}", opened.failed);
            let got = &opened.done[0];
            assert_eq!(
                got.output,
                out_dir.join("Trip Photos"),
                "{case}: {:?}",
                got.note
            );
            assert_eq!(got.note.as_deref(), Some("Unpacked, 3 files."), "{case}");
            assert_eq!(
                got.signature
                    .as_ref()
                    .is_some_and(SignatureCheck::is_signed),
                signed,
                "{case}"
            );
            let root = out_dir.join("Trip Photos");
            assert_eq!(std::fs::read(root.join("notes.txt")).unwrap(), b"notes");
            assert_eq!(
                std::fs::read(root.join("day one/a.jpg")).unwrap().len(),
                70_000
            );
            assert_eq!(
                std::fs::read(root.join("day one/raw/b.raw")).unwrap(),
                b"raw"
            );
            assert!(root.join("empty").is_dir());
            // The .tar the decrypt wrote on the way is gone.
            assert_eq!(
                names(&out_dir),
                vec!["Trip Photos".to_owned(), expect.to_owned()]
            );
        }
        let _ = std::fs::remove_dir_all(&base);
    }

    /// With unpacking off the archive is saved as one file, under its name.
    #[test]
    fn a_folder_archive_stays_a_tar_when_unpacking_is_off() {
        let dir = std::env::temp_dir().join("agepony-tasks-folder-tar");
        let _ = std::fs::remove_dir_all(&dir);
        let src = dir.join("docs");
        std::fs::create_dir_all(&src).unwrap();
        std::fs::write(src.join("a.txt"), b"a").unwrap();
        let pass = || SecretString::from("another passphrase".to_owned());
        let done = wait(spawn(
            Job::Encrypt {
                inputs: vec![src],
                lock: Lock::Passphrase(pass()),
                armor: true,
                sign: None,
                hide_name: None,
            },
            || {},
        ));
        assert!(done.failed.is_empty(), "{:?}", done.failed);
        let opened = wait(spawn(
            Job::Decrypt {
                inputs: vec![dir.join("docs.tar.age")],
                unlock: Unlock::Passphrase(pass()),
                unpack: false,
            },
            || {},
        ));
        assert_eq!(opened.done[0].output, dir.join("docs.tar"));
        let entries = agepony_core::archive::tar::extract_paths(
            &std::fs::read(dir.join("docs.tar")).unwrap(),
        )
        .unwrap();
        assert_eq!(entries[0].0.path, "docs/");
        assert_eq!(entries[1].0.path, "docs/a.txt");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
