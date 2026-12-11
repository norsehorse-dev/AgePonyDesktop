//! The `App` struct: every piece of persistent UI state lives here.
//!
//! Immediate mode means [`App::ui`] runs top to bottom every frame and nothing
//! is retained between frames except these fields. There is no view identity,
//! no diffing, and no `@State`. If you want something to still be there next
//! frame, it goes in this struct.

use crate::i18n::{t, tf, tn};
use crate::panels;
use crate::tasks::Running;
use agepony_core::book::Book;
use agepony_core::store::{Kind, Store};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::path::PathBuf;

/// Which destination the rail has selected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum Tab {
    /// Everything age: encrypt and decrypt, files and text (issue #5). The
    /// aliases absorb prefs persisted under the old flat rail (Files and Text,
    /// and before those merged, Encrypt and Decrypt), so an upgrade keeps the
    /// rest of the blob instead of failing it all back to defaults.
    #[default]
    #[serde(alias = "Files", alias = "Text", alias = "Encrypt", alias = "Decrypt")]
    Age,
    /// SSHSIG: sign and verify, and the trusted-signers list.
    #[serde(alias = "Sign")]
    Sshsig,
    /// Identities and recipients. The alias folds in the old standalone
    /// Recipients destination.
    #[serde(alias = "Recipients")]
    Identities,
    /// Notes, each body under its own passphrase (3.0.0).
    Notes,
    /// Appearance, storage, and what this build is.
    Settings,
}

impl Tab {
    pub(crate) const ALL: [Tab; 5] = [
        Tab::Age,
        Tab::Sshsig,
        Tab::Identities,
        Tab::Notes,
        Tab::Settings,
    ];

    pub(crate) fn label(self) -> &'static str {
        match self {
            Tab::Age => "AGE",
            Tab::Sshsig => "SSHSIG",
            Tab::Identities => t("Identities"),
            Tab::Notes => t("Notes"),
            Tab::Settings => t("Settings"),
        }
    }

    /// The rail glyph for this destination.
    pub(crate) const fn icon(self) -> char {
        match self {
            Tab::Age => crate::theme::icon::FILES,
            Tab::Sshsig => crate::theme::icon::CIRCLE_CHECK,
            Tab::Identities => crate::theme::icon::KEY_ROUND,
            Tab::Notes => crate::theme::icon::PENCIL,
            Tab::Settings => crate::theme::icon::SETTINGS,
        }
    }
}

/// Which AGE sub-screen is showing (issue #5).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum AgeTab {
    /// Encrypt and decrypt files.
    #[default]
    Files,
    /// Encrypt and decrypt pasted text.
    Text,
}

/// Which key family the Identities tab is showing (issue #5).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum IdFamily {
    /// age encryption keys.
    #[default]
    Age,
    /// SSHSIG signing keys.
    Sshsig,
}

/// The private-keys half or the public-list half of a family (issue #5).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum IdSection {
    /// Private keys, i.e. identities.
    #[default]
    Identity,
    /// Public list: recipients for AGE, trusted signers for SSHSIG.
    Public,
}

/// Which AGE operation is showing: encrypt or decrypt (issue #5).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum AgeMode {
    /// Sealing.
    #[default]
    Encrypt,
    /// Opening.
    Decrypt,
}

/// What will happen to a queued file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileAction {
    /// Encrypt it.
    Seal,
    /// Decrypt it.
    Open,
}

/// One file in the queue, and what has become of it.
pub struct QueuedFile {
    /// Where it is.
    pub path: PathBuf,
    /// Which group it landed in. Decided by reading the file's header, not its
    /// name — see [`agepony_core::decrypt::looks_like_age_file`].
    pub action: FileAction,
    /// Its size when it was queued, for the row's detail line.
    pub size: Option<u64>,
    /// `Ok(output)` once it has been written, `Err(why)` once it has failed,
    /// `None` while it is still waiting or running. Results are folded in here
    /// from the finished job, so a row keeps its answer after the job object
    /// is gone and a re-run knows to leave it alone.
    pub outcome: Option<Result<PathBuf, String>>,
    /// For a decrypted file: what its signature turned out to be.
    pub signature: Option<agepony_core::decrypt::SignatureCheck>,
    /// Something to say about a file that did finish (its hidden name could
    /// not be read).
    pub note: Option<String>,
}

/// Where the decrypt panel gets its identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum DecryptSource {
    /// The active identity from the store.
    #[default]
    Active,
    /// An identity file chosen at runtime.
    File,
    /// A passphrase-encrypted file, no identity involved.
    Passphrase,
}

/// Everything the Files screen remembers between frames.
#[derive(Default)]
pub struct FilesState {
    /// Every file that has been dropped or chosen, in arrival order.
    pub queue: Vec<QueuedFile>,

    // ---- sealing --------------------------------------------------------
    /// Names of the book entries that are ticked.
    pub picked: BTreeSet<String>,
    /// Recipients typed directly, one per line.
    pub extra: String,
    /// Use a passphrase instead of recipients.
    pub use_passphrase: bool,
    /// The sealing passphrase, held only while the screen is open.
    pub passphrase: String,
    /// ASCII armor the output.
    pub armor: bool,
    /// Bundle several seal files into one `.tar.age` instead of one each.
    pub bundle: bool,
    /// Hide file name: save the encrypted file under a name that gives
    /// nothing away and keep the real one inside it. Remembered.
    pub hide_name: bool,
    /// The outer name to use while `hide_name` is on. Blank means random.
    pub outer_name: String,
    /// Unpack a decrypted folder archive into a folder. Remembered.
    pub unpack: bool,
    /// Sign while sealing with this signing key (3.0.0).
    pub sign_key_id: Option<String>,
    /// Unlocks that signing key, if it is protected.
    pub sign_passphrase: String,

    // ---- opening --------------------------------------------------------
    /// Where the identity comes from.
    pub source: DecryptSource,
    /// Identity files chosen when `source` is [`DecryptSource::File`].
    pub identity_files: Vec<PathBuf>,
    /// The file's passphrase, for [`DecryptSource::Passphrase`].
    pub open_passphrase: String,
    /// The passphrase that unlocks a protected identity file.
    pub identity_passphrase: String,

    // ---- in flight ------------------------------------------------------
    /// The sealing job, if one is running. Two jobs, not one: a mixed drop
    /// runs both groups, and neither should wait for the other.
    pub seal_job: Option<Running>,
    /// The opening job, if one is running.
    pub open_job: Option<Running>,
}

impl FilesState {
    /// Fold a finished job's results into the queue and return its summary.
    ///
    /// After this the rows own their outcomes and the job can be dropped,
    /// which is what lets "run again" know which rows are already settled.
    pub fn absorb(&mut self, job: Running) -> String {
        for done in &job.done {
            if let Some(row) = self.queue.iter_mut().find(|q| q.path == done.input) {
                row.outcome = Some(Ok(done.output.clone()));
                row.signature.clone_from(&done.signature);
                row.note.clone_from(&done.note);
            }
        }
        for (input, why) in &job.failed {
            if let Some(row) = self.queue.iter_mut().find(|q| &q.path == input) {
                row.outcome = Some(Err(why.clone()));
            }
        }
        job.summary()
    }

    /// A one-line caption for whichever job is mid-file, for the status strip.
    #[must_use]
    pub fn running_caption(&self) -> Option<String> {
        let caption = |job: &Running, sealing: bool| {
            job.current.as_ref().map(|p| {
                let name = p.file_name().map_or_else(
                    || p.display().to_string(),
                    |n| n.to_string_lossy().into_owned(),
                );
                if sealing {
                    tf("Sealing {0}", &[&name])
                } else {
                    tf("Opening {0}", &[&name])
                }
            })
        };
        self.seal_job
            .as_ref()
            .filter(|j| j.in_flight())
            .and_then(|j| caption(j, true))
            .or_else(|| {
                self.open_job
                    .as_ref()
                    .filter(|j| j.in_flight())
                    .and_then(|j| caption(j, false))
            })
    }

    /// Whether either group is mid-run.
    #[must_use]
    pub fn busy(&self) -> bool {
        self.seal_job.as_ref().is_some_and(Running::in_flight)
            || self.open_job.as_ref().is_some_and(Running::in_flight)
    }
}

/// The result of the last Text operation.
///
/// Ciphertext is public and safe to keep across frames; decrypted plaintext is
/// held in a [`Zeroizing`] buffer so it is wiped when it is replaced or cleared,
/// honouring the "plaintext never lingers" invariant in a screen that — unlike
/// the file path — necessarily shows it.
#[derive(Default)]
pub enum TextOutput {
    /// Nothing produced yet.
    #[default]
    Empty,
    /// Armored ciphertext from an encrypt. Public; safe to display and keep.
    Ciphertext(String),
    /// Plaintext from a decrypt. Zeroized on drop and on clear.
    Plaintext(zeroize::Zeroizing<String>),
}

impl TextOutput {
    /// The text to show and copy, if any.
    #[must_use]
    pub fn as_str(&self) -> Option<&str> {
        match self {
            TextOutput::Empty => None,
            TextOutput::Ciphertext(s) => Some(s),
            TextOutput::Plaintext(s) => Some(s),
        }
    }

    /// Whether this output is decrypted plaintext (shown with a warning).
    #[must_use]
    pub fn is_plaintext(&self) -> bool {
        matches!(self, TextOutput::Plaintext(_))
    }
}

/// Everything the Text screen remembers between frames.
///
/// A departure from the file path, which never holds plaintext at all: text
/// mode must show a decrypted note, so `input` and `output` can carry secrets.
/// Both are cleared on Escape, on leaving the tab, and by the Clear button, and
/// the decrypted `output` is [`Zeroizing`].
#[derive(Default)]
pub struct TextState {
    /// Decrypt (true) vs encrypt (false).
    pub decrypt: bool,
    /// The text being encrypted, or the armored ciphertext being decrypted.
    pub input: String,
    /// The result of the last run.
    pub output: TextOutput,

    // ---- encrypt --------------------------------------------------------
    /// Names of the book entries that are ticked.
    pub picked: BTreeSet<String>,
    /// Recipients typed directly, one per line.
    pub extra: String,
    /// Use a passphrase instead of recipients.
    pub use_passphrase: bool,
    /// The sealing passphrase.
    pub passphrase: String,
    /// Sign while sealing with this signing key (3.0.0).
    pub sign_key_id: Option<String>,
    /// Unlocks that signing key, if it is protected.
    pub sign_passphrase: String,

    // ---- decrypt --------------------------------------------------------
    /// Where the identity comes from.
    pub source: DecryptSource,
    /// The passphrase that unlocks a protected active identity.
    pub identity_passphrase: String,
    /// The passphrase for a passphrase-encrypted message.
    pub open_passphrase: String,
    /// The last decrypted message's signature check.
    pub signature: Option<agepony_core::decrypt::SignatureCheck>,
}

impl TextState {
    /// Drop any secrets held in the screen's buffers.
    pub fn clear_secrets(&mut self) {
        use zeroize::Zeroize;
        self.input.zeroize();
        self.output = TextOutput::Empty;
        self.signature = None;
        self.passphrase.zeroize();
        self.sign_passphrase.zeroize();
        self.identity_passphrase.zeroize();
        self.open_passphrase.zeroize();
    }
}

/// Which Sign sub-screen is showing.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum SignMode {
    /// Sign a file with a stored signing key.
    #[default]
    Sign,
    /// Verify a file against a detached signature.
    Verify,
}

/// How much a verified signature is trusted.
#[derive(Debug, Clone)]
pub enum Trust {
    /// The signer is known: the matched name.
    Known(String),
    /// Cryptographically valid, but the signer is not in any store. Carries the
    /// signer's wire blob so it can be trusted with one click.
    ValidUnknown(Vec<u8>),
    /// Cryptographically valid, but not from one of the signers the user said
    /// they expected (issue #5). Carries who actually signed.
    Unexpected(String),
    /// Valid and from a trusted signer, but that signer's allowed_signers
    /// restrictions refuse it (namespace, validity window, no touch). The
    /// name, and why.
    Refused(String, String),
    /// The signature did not verify: why.
    Invalid(String),
}

/// The outcome of the last verify, held for display.
#[derive(Debug, Clone)]
pub struct VerifyOutcome {
    /// The trust decision.
    pub trust: Trust,
    /// The signer key type.
    pub key_type: String,
    /// The signer's fingerprint, when the signature was structurally valid.
    pub fingerprint: Option<String>,
    /// The SSHSIG namespace the signature was made under.
    pub namespace: String,
}

/// One file of a batch verify.
pub struct BatchRow {
    /// The file that was checked.
    pub file: PathBuf,
    /// The cryptographic verdict, or why there is none.
    pub verdict: Result<agepony_core::signing::Verdict, String>,
    /// The name being typed to trust an unknown signer from this row.
    pub trust_name: String,
}

/// A batch verify: files checked against the `.sig` beside each of them.
#[derive(Default)]
pub struct BatchVerify {
    /// Results arriving from the worker.
    pub rx: Option<std::sync::mpsc::Receiver<BatchRow>>,
    /// How many pairs the run was given.
    pub total: usize,
    /// Rows finished so far, in order.
    pub rows: Vec<BatchRow>,
    /// Files that had no `.sig` beside them.
    pub alone: Vec<PathBuf>,
    /// A line about the pick (a folder that was cut short).
    pub note: Option<String>,
}

/// Everything the Sign screen remembers between frames.
#[derive(Default)]
pub struct SignState {
    /// Which sub-screen.
    pub mode: SignMode,

    // ---- sign -----------------------------------------------------------
    /// The chosen signing key's id.
    pub sign_key_id: Option<String>,
    /// Files to sign.
    pub sign_files: Vec<PathBuf>,
    /// Passphrase for a protected signing key.
    pub sign_passphrase: String,
    /// Namespace to sign under. Defaults to the legacy `agepony` (set lazily in
    /// the panel); a user can change it for `ssh-keygen` interop (issue #3).
    pub sign_namespace: String,
    /// Sign pasted text instead of files (issue #4).
    pub sign_text_mode: bool,
    /// The text to sign in text mode.
    pub sign_text: String,
    /// The armored signature produced for signed text, shown for copying.
    pub sign_text_output: String,

    // ---- verify ---------------------------------------------------------
    /// The file being verified.
    pub verify_file: Option<PathBuf>,
    /// Its detached signature file.
    pub verify_sig: Option<PathBuf>,
    /// The last verdict.
    pub verify_result: Option<VerifyOutcome>,
    /// The name typed to trust an unknown-but-valid signer.
    pub trust_name: String,
    /// Verify pasted text instead of files (issue #4).
    pub verify_text_mode: bool,
    /// Verify many files against their `.sig` files at once.
    pub verify_many: bool,
    /// The running or finished batch verify.
    pub batch: BatchVerify,
    /// The text whose signature is being verified in text mode.
    pub verify_text: String,
    /// The pasted armored signature to verify in text mode.
    pub verify_sig_text: String,
    /// The signer ids the user expects for this verification. Empty accepts any
    /// trusted signer; non-empty passes only these (issue #5).
    pub verify_expect: std::collections::BTreeSet<String>,

    // ---- signers form ---------------------------------------------------
    /// Name for a trusted signer being pasted.
    pub new_signer_name: String,
    /// The SSH public-key line for a trusted signer being pasted.
    pub new_signer_line: String,
    /// An allowed_signers file read but not yet imported: its text, and what
    /// importing it would do, for the user to confirm.
    pub import_preview: Option<(String, Vec<agepony_core::signing::signers::ImportPreview>)>,
}

/// State for the "upgrade to quantum-safe" migration on the Settings screen.
#[derive(Default)]
pub struct MigrateState {
    /// The chosen post-quantum target identity id.
    pub target_id: Option<String>,
    /// The `.age` files to migrate.
    pub files: Vec<PathBuf>,
    /// The folder they were found under, when a folder was picked.
    pub root: Option<PathBuf>,
    /// What the last folder pick found, for the line under the buttons.
    pub found: Option<String>,
    /// The destination folder for the re-encrypted copies.
    pub dest: Option<PathBuf>,
    /// A shared passphrase for any passphrase-encrypted inputs.
    pub passphrase: String,
    /// The running batch, if one is in flight or just finished.
    pub job: Option<Running>,
}

/// Transient state for the Identities panel.
#[derive(Default)]
pub struct IdentitiesUi {
    /// Filter over the age identities list (shown once it is long).
    pub search: String,
    /// Filter over the SSH signing keys list.
    pub ssh_search: String,
    /// Label for the identity about to be created or imported.
    pub label: String,
    /// Protect the new identity with a passphrase.
    pub protect: bool,
    /// That passphrase.
    pub passphrase: String,
    /// Passphrase for unlocking a file being imported.
    pub import_passphrase: String,
    /// Id being renamed, and the text typed so far.
    pub renaming: Option<(String, String)>,
    /// Id pending deletion, and the confirmation text typed so far.
    pub deleting: Option<(String, String)>,
    /// Signing-key id being renamed, and the text typed so far.
    pub ssh_renaming: Option<(String, String)>,
    /// Signing-key id pending deletion, and the confirmation text typed so far.
    pub ssh_deleting: Option<(String, String)>,
    /// Whether the porting QR code is on screen.
    pub show_qr: bool,
    /// Cached QR code, keyed by the recipient it encodes. Rebuilding a
    /// version-26 code every frame would be silly.
    pub qr: Option<(String, crate::qr::Rendered)>,
    /// An identity that arrived from another device, waiting to be named and
    /// installed.
    pub pending_port: Option<PendingPort>,
}

/// A ported identity held between arriving and being installed.
pub struct PendingPort {
    /// What was in the file.
    pub ported: agepony_core::porting::Ported,
    /// The label the user will store it under.
    pub label: String,
}

/// Transient state for the Recipients panel.
#[derive(Default)]
pub struct RecipientsUi {
    /// Search box contents.
    pub search: String,
    /// The name being edited, or `None` when adding.
    pub editing: Option<String>,
    /// Form fields.
    pub name: String,
    /// Form fields.
    pub recipient: String,
    /// Form fields.
    pub note: String,
    /// Whether the add/edit form is open.
    pub form_open: bool,
}

/// What the Notes screen is showing.
#[derive(Default)]
pub enum NoteView {
    /// The list.
    #[default]
    List,
    /// The new-note form.
    New,
    /// One note, asking for its passphrase.
    Locked(String),
    /// One note, open: id, title, body (zeroized), and the passphrase it
    /// opened with, reused to save unless a new one is typed.
    Open {
        /// Note id.
        id: String,
        /// Title being edited.
        title: String,
        /// Body being edited.
        body: zeroize::Zeroizing<String>,
        /// The passphrase it opened with.
        passphrase: zeroize::Zeroizing<String>,
    },
}

/// Everything the Notes screen remembers between frames. Holds plaintext
/// only while a note is open; cleared on lock and on leaving the tab.
#[derive(Default)]
pub struct NotesUi {
    /// What is showing.
    pub view: NoteView,
    /// Search box.
    pub search: String,
    /// New-note title.
    pub new_title: String,
    /// New-note body.
    pub new_body: zeroize::Zeroizing<String>,
    /// Passphrase typed (new note, unlocking one, or a new one when saving).
    pub passphrase: zeroize::Zeroizing<String>,
    /// Confirmation of a new passphrase.
    pub passphrase2: zeroize::Zeroizing<String>,
    /// Show Recently deleted.
    pub show_trash: bool,
}

impl NotesUi {
    /// Drop every plaintext and passphrase the screen holds.
    pub fn clear_secrets(&mut self) {
        self.view = NoteView::List;
        self.new_title.clear();
        self.new_body = zeroize::Zeroizing::default();
        self.passphrase = zeroize::Zeroizing::default();
        self.passphrase2 = zeroize::Zeroizing::default();
    }
}

/// The App lock section's form fields.
#[derive(Default)]
pub struct LockUi {
    /// PIN (false) or password (true) for a new secret.
    pub use_password: bool,
    /// New secret.
    pub new1: zeroize::Zeroizing<String>,
    /// New secret again.
    pub new2: zeroize::Zeroizing<String>,
    /// The current secret, for changes.
    pub current: zeroize::Zeroizing<String>,
    /// Which change form is open.
    pub form: LockForm,
}

/// The open App lock form.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum LockForm {
    /// None open.
    #[default]
    None,
    /// Change the PIN/password.
    Change,
    /// Remove the lock.
    Remove,
    /// Set a duress PIN.
    SetDuress,
    /// Remove the duress PIN.
    RemoveDuress,
}

impl LockUi {
    /// Clear every field.
    pub fn clear(&mut self) {
        *self = Self {
            use_password: self.use_password,
            ..Self::default()
        };
    }
}

/// The handful of UI choices worth remembering between launches.
///
/// Deliberately small. Window geometry is eframe's job (`persist_window`), and
/// nothing here is secret — no passphrases, no file paths, no key material, so
/// the persisted blob is as boring as the recipient book.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct Prefs {
    tab: Tab,
    armor: bool,
    /// Hide file name on the Files screen (3.0.0). Off by default.
    #[serde(default)]
    hide_name: bool,
    /// Leave a decrypted folder archive as one `.tar` (3.0.0). Stored as the
    /// negative so the default, unpacking, needs no migration.
    #[serde(default)]
    keep_tar: bool,
    decrypt_source: DecryptSource,
    show_qr: bool,
    #[serde(default)]
    theme: ThemeChoice,
    /// Let screenshots and screen sharing see the window (3.0.0). Off by
    /// default, as on Android.
    #[serde(default)]
    allow_screenshots: bool,
    /// Interface language (3.0.0). Absent follows the system.
    #[serde(default)]
    language: Option<String>,
}

/// Light, dark, or whatever the desktop is set to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum ThemeChoice {
    /// Follow the OS. The default, and what most people expect.
    #[default]
    System,
    /// Always light.
    Light,
    /// Always dark.
    Dark,
}

impl ThemeChoice {
    /// Every choice, in the order the Settings screen offers them.
    pub(crate) const ALL: [ThemeChoice; 3] =
        [ThemeChoice::System, ThemeChoice::Light, ThemeChoice::Dark];

    pub(crate) fn label(self) -> &'static str {
        match self {
            ThemeChoice::System => t("Auto"),
            ThemeChoice::Light => t("Light"),
            ThemeChoice::Dark => t("Dark"),
        }
    }

    pub(crate) fn apply(self, ctx: &egui::Context) {
        ctx.set_theme(match self {
            ThemeChoice::System => egui::ThemePreference::System,
            ThemeChoice::Light => egui::ThemePreference::Light,
            ThemeChoice::Dark => egui::ThemePreference::Dark,
        });
    }
}

const PREFS_KEY: &str = "agepony-prefs";

/// The application.
pub struct App {
    /// Selected rail destination.
    pub tab: Tab,
    /// Which AGE operation (encrypt/decrypt) is showing (issue #5).
    pub age_mode: AgeMode,
    /// Which AGE input kind (files/text) is showing (issue #5).
    pub age_tab: AgeTab,
    /// Which key family the Identities tab is showing (issue #5).
    pub id_family: IdFamily,
    /// The private-keys or public-list half of that family (issue #5).
    pub id_section: IdSection,
    /// Files screen state.
    pub files: FilesState,
    /// Text screen state.
    pub text: TextState,
    /// Identities panel state.
    pub identities: IdentitiesUi,
    /// Recipients panel state.
    pub recipients: RecipientsUi,
    /// Sign screen state.
    pub sign: SignState,
    /// Migration (upgrade-to-quantum-safe) state.
    pub migrate: MigrateState,
    /// Which Settings page is showing.
    pub settings_page: usize,
    /// The chosen interface language; `None` follows the system.
    pub language: Option<String>,
    /// Backup, key transfer and paper backup (Settings).
    pub moving: crate::panels::moving::MovingUi,
    /// The identity store.
    pub store: Store,
    /// The signing-key store (OpenSSH keys AgePony can sign with).
    pub signing_store: agepony_core::signing::store::SigningStore,
    /// The trusted-signers list.
    pub signers: agepony_core::signing::signers::Signers,
    /// Where the trusted-signers list is stored.
    pub signers_path: PathBuf,
    /// The recipient book.
    pub book: Book,
    /// Where the book is stored.
    pub book_path: PathBuf,
    /// Where everything is stored.
    pub config_dir: PathBuf,
    /// A message to show at the bottom of the window.
    pub status: Option<String>,
    /// The confirmation text typed into the panic-wipe box on Settings.
    pub wipe_confirm: String,
    /// Light, dark or follow the OS.
    pub theme: ThemeChoice,
    /// Set once the theme has been pushed into egui, so it is applied on the
    /// first frame rather than only when changed.
    theme_applied: bool,
    /// Let screenshots and screen sharing see the window.
    pub allow_screenshots: bool,
    /// Names typed into "trust this signer" boxes under decrypt verdicts,
    /// keyed by which verdict they belong to.
    pub verdict_names: std::collections::HashMap<String, String>,
    /// The app lock (3.0.0).
    pub lock: agepony_core::lock::AppLock,
    /// Whether the lock screen is up. Nothing behind it is drawn.
    pub locked: bool,
    /// Why the lock cannot be used at all (a damaged lock.json), if so.
    pub lock_broken: Option<String>,
    /// The lock screen's input.
    pub lock_input: zeroize::Zeroizing<String>,
    /// The lock screen's message (wrong, wait).
    pub lock_message: Option<String>,
    /// The App lock section's form.
    pub lock_ui: LockUi,
    /// Last input, for the idle lock (monotonic).
    last_activity: std::time::Instant,
    /// Last input as Unix time. The monotonic clock stops while a Mac sleeps,
    /// so the idle lock goes by whichever of the two has moved further.
    last_activity_wall: i64,
    /// Drop egui's per-field state (it holds an undo history of everything
    /// typed, password fields included) at the start of the next frame.
    forget_text: bool,
    /// Drop all of egui's remembered widget state (after a wipe).
    forget_ui: bool,
    /// The notes, open once unlocked (or at launch when there is no lock).
    pub notes: Option<agepony_core::notes::Notes>,
    /// Why the notes could not be opened, if so.
    pub notes_error: Option<String>,
    /// The Notes screen.
    pub notes_ui: NotesUi,
    /// The capture setting last pushed to the OS window, so it is re-applied
    /// only when it changes.
    capture_applied: Option<bool>,
    /// Whether a capture-protection failure has been reported already.
    capture_error_shown: bool,
}

impl App {
    /// Build the app, loading the store and book from the config directory.
    #[must_use]
    pub fn new(cc: &eframe::CreationContext<'_>) -> Self {
        let prefs: Prefs = cc
            .storage
            .and_then(|s| eframe::get_value(s, PREFS_KEY))
            .unwrap_or_default();
        // Before anything below words a status line.
        if let Some(code) = prefs.language.as_deref() {
            crate::i18n::set_language(code);
        }
        let config_dir = config_dir();
        let book_path = config_dir.join("recipients.json");
        let signers_path = config_dir.join("signers.json");

        let mut status = None;
        let book = Book::load(&book_path).unwrap_or_else(|e| {
            status = Some(tf(
                "Could not load the recipient book: {0}",
                &[&crate::i18n::err(&e)],
            ));
            Book::default()
        });
        let signing_store = agepony_core::signing::store::SigningStore::open(&config_dir)
            .unwrap_or_else(|e| {
                status = Some(tf(
                    "Could not open the signing-key store: {0}",
                    &[&crate::i18n::err(&e)],
                ));
                agepony_core::signing::store::SigningStore::open(&recovery_dir(&config_dir))
                    .or_else(|_| {
                        agepony_core::signing::store::SigningStore::open(&fresh_recovery_dir(
                            &config_dir,
                        ))
                    })
                    .unwrap_or_else(|_| unreachable!())
            });
        let signers =
            agepony_core::signing::signers::Signers::load(&signers_path).unwrap_or_else(|e| {
                status = Some(tf(
                    "Could not load the trusted-signers list: {0}",
                    &[&crate::i18n::err(&e)],
                ));
                agepony_core::signing::signers::Signers::default()
            });

        let store = Store::open(&config_dir).unwrap_or_else(|e| {
            status = Some(tf(
                "Could not open the identity store: {0}",
                &[&crate::i18n::err(&e)],
            ));
            // An unreadable index must not take the whole app down, but it also
            // must not silently overwrite whatever is there. Opening a store
            // rooted at a scratch path keeps the app usable and leaves the real
            // index alone for the user to look at.
            Store::open(&recovery_dir(&config_dir))
                .or_else(|_| Store::open(&fresh_recovery_dir(&config_dir)))
                .unwrap_or_else(|_| unreachable!())
        });

        // Bring the book into line with the store before the first frame. This
        // is what backfills recipients for identities generated before they
        // were linked, and what clears any whose key is gone.
        let mut book = book;
        match agepony_core::vault::reconcile(&store, &mut book) {
            Ok(s) if s.is_clean() => {}
            Ok(s) => {
                // One whole sentence for each mix of what changed, so each
                // can be put into another language as it stands.
                let (a, r, u) = (s.added, s.removed, s.updated);
                status = Some(match (a > 0, r > 0, u > 0) {
                    (true, true, true) => tf(
                        "Recipient book updated: added {0} of your own recipient(s), \
                         dropped {1} whose identity is gone, refreshed {2}",
                        &[&a, &r, &u],
                    ),
                    (true, true, false) => tf(
                        "Recipient book updated: added {0} of your own recipient(s), \
                         dropped {1} whose identity is gone",
                        &[&a, &r],
                    ),
                    (true, false, true) => tf(
                        "Recipient book updated: added {0} of your own recipient(s), \
                         refreshed {1}",
                        &[&a, &u],
                    ),
                    (true, false, false) => tf(
                        "Recipient book updated: added {0} of your own recipient(s)",
                        &[&a],
                    ),
                    (false, true, true) => tf(
                        "Recipient book updated: dropped {0} whose identity is gone, \
                         refreshed {1}",
                        &[&r, &u],
                    ),
                    (false, true, false) => tf(
                        "Recipient book updated: dropped {0} whose identity is gone",
                        &[&r],
                    ),
                    (false, false, _) => tf("Recipient book updated: refreshed {0}", &[&u]),
                });
                if let Err(e) = book.save(&book_path) {
                    status = Some(tf(
                        "Could not save the recipient book: {0}",
                        &[&crate::i18n::err(&e)],
                    ));
                }
            }
            Err(e) => {
                status = Some(tf(
                    "Could not reconcile the recipient book: {0}",
                    &[&crate::i18n::err(&e)],
                ));
            }
        }

        let (lock, lock_broken) = match agepony_core::lock::AppLock::open(&config_dir) {
            Ok(l) => (l, None),
            // A lock file that cannot be read keeps the app locked: never
            // fall open.
            Err(e) => (
                agepony_core::lock::AppLock::open(&config_dir.join("no-such-dir"))
                    .unwrap_or_else(|_| unreachable!()),
                Some(crate::i18n::err(&e)),
            ),
        };
        let locked = lock.is_set() || lock_broken.is_some();
        let (notes, notes_error) = if locked {
            (None, None)
        } else {
            match agepony_core::notes::Notes::plain_key(&config_dir)
                .and_then(|k| agepony_core::notes::Notes::open(&config_dir, k))
            {
                Ok(n) => (Some(n), None),
                Err(e) => (None, Some(crate::i18n::err(&e))),
            }
        };

        Self {
            tab: prefs.tab,
            age_mode: AgeMode::default(),
            age_tab: AgeTab::default(),
            id_family: IdFamily::default(),
            id_section: IdSection::default(),
            files: FilesState {
                armor: prefs.armor,
                hide_name: prefs.hide_name,
                unpack: !prefs.keep_tar,
                source: prefs.decrypt_source,
                ..FilesState::default()
            },
            text: TextState::default(),
            identities: IdentitiesUi {
                show_qr: prefs.show_qr,
                ..IdentitiesUi::default()
            },
            recipients: RecipientsUi::default(),
            sign: SignState::default(),
            migrate: MigrateState::default(),
            settings_page: 0,
            language: prefs.language.clone(),
            moving: crate::panels::moving::MovingUi::default(),
            store,
            signing_store,
            signers,
            signers_path,
            book,
            book_path,
            config_dir,
            status,
            wipe_confirm: String::new(),
            theme: prefs.theme,
            theme_applied: false,
            allow_screenshots: prefs.allow_screenshots,
            verdict_names: std::collections::HashMap::new(),
            lock,
            locked,
            lock_broken,
            lock_input: zeroize::Zeroizing::default(),
            lock_message: None,
            lock_ui: LockUi::default(),
            last_activity: std::time::Instant::now(),
            last_activity_wall: agepony_core::clock::now_unix(),
            forget_text: false,
            forget_ui: false,
            notes,
            notes_error,
            notes_ui: NotesUi::default(),
            capture_applied: None,
            capture_error_shown: false,
        }
    }

    /// Choose the interface language; `None` goes back to the system's.
    pub fn set_language(&mut self, code: Option<&str>) {
        self.language = code.map(str::to_owned);
        match code {
            Some(code) => crate::i18n::set_language(code),
            None => crate::i18n::set_language(crate::i18n::system_language()),
        }
    }

    /// Save the recipient book, reporting failure in the status bar.
    pub fn save_book(&mut self) {
        if let Err(e) = self.book.save(&self.book_path) {
            self.status = Some(tf(
                "Could not save the recipient book: {0}",
                &[&crate::i18n::err(&e)],
            ));
        }
    }

    /// Save the trusted-signers list, reporting failure in the status bar.
    pub fn save_signers(&mut self) {
        if let Err(e) = self.signers.save(&self.signers_path) {
            self.status = Some(tf(
                "Could not save the trusted-signers list: {0}",
                &[&crate::i18n::err(&e)],
            ));
        }
    }

    /// Set the status line from a fallible operation.
    pub fn report(&mut self, result: agepony_core::Result<String>) {
        self.status = Some(match result {
            Ok(msg) => msg,
            Err(e) => crate::i18n::err(&e),
        });
    }
}

impl App {
    /// Drop every secret the UI holds: typed passphrases, decrypted text, an
    /// open note, and the notes key. Called on lock and before a wipe.
    pub fn drop_secrets(&mut self) {
        use zeroize::Zeroize;
        self.text.clear_secrets();
        self.files.passphrase.zeroize();
        self.files.open_passphrase.zeroize();
        self.files.identity_passphrase.zeroize();
        self.files.sign_passphrase.zeroize();
        self.sign.sign_passphrase.zeroize();
        self.sign.sign_text.zeroize();
        self.sign.sign_text_output.zeroize();
        self.sign.verify_text.zeroize();
        self.migrate.passphrase.zeroize();
        self.identities.passphrase.zeroize();
        self.identities.import_passphrase.zeroize();
        self.identities.pending_port = None;
        // Closes a receive session's port and drops its one-time key too.
        self.moving = crate::panels::moving::MovingUi::default();
        self.notes_ui.clear_secrets();
        // Searches are typed titles; they go too.
        self.notes_ui.search.zeroize();
        self.lock_ui.clear();
        self.lock_input = zeroize::Zeroizing::default();
        self.wipe_confirm.zeroize();
        self.notes = None;
        self.forget_text_history();
    }

    /// Have egui forget every text field's state, its undo history included,
    /// at the start of the next frame. The history keeps copies of what was
    /// typed, password fields too, so it goes whenever secrets do.
    pub fn forget_text_history(&mut self) {
        self.forget_text = true;
    }

    /// Count this moment as use, for the idle lock.
    pub fn mark_active(&mut self) {
        self.last_activity = std::time::Instant::now();
        self.last_activity_wall = agepony_core::clock::now_unix();
    }

    /// Seconds since the last use, by whichever clock moved further.
    fn idle_secs(&self) -> u64 {
        let mono = self.last_activity.elapsed().as_secs();
        let wall = agepony_core::clock::now_unix().saturating_sub(self.last_activity_wall);
        // A clock set backwards gives a negative wall figure: ignore it.
        mono.max(u64::try_from(wall).unwrap_or(0))
    }

    /// Put the lock screen up (when a lock is set).
    pub fn lock_now(&mut self) {
        if self.lock.is_set() && !self.locked {
            self.drop_secrets();
            self.locked = true;
            self.lock_message = None;
        }
    }

    /// Open the notes with `key`, reporting trouble in the status line.
    pub fn open_notes(&mut self, key: zeroize::Zeroizing<[u8; 32]>) {
        match agepony_core::notes::Notes::open(&self.config_dir, key) {
            Ok(n) => {
                self.notes = Some(n);
                self.notes_error = None;
            }
            Err(e) => {
                self.notes = None;
                self.notes_error = Some(crate::i18n::err(&e));
            }
        }
    }

    /// Delete everything AgePony holds: identities, signing keys, recipients,
    /// trusted signers, notes, the lock, and the remembered choices. The panic
    /// wipe, the duress PIN and erase-after-failures all end here. Afterwards
    /// the app looks like a fresh install.
    ///
    /// Returns a problem description if any part failed.
    pub fn wipe_everything(&mut self) -> Option<String> {
        self.drop_secrets();
        let mut trouble = None;
        // Each store first, so a store opened from a fallback still removes
        // what its own index points at...
        if let Err(e) = self.store.wipe() {
            trouble = Some(crate::i18n::err(&e));
        }
        if let Err(e) = self.signing_store.wipe() {
            trouble = Some(crate::i18n::err(&e));
        }
        // ...then everything in the settings folder, so nothing is left
        // behind: no empty lists, no recovery copies, no notes, no lock.
        if let Err(e) = sweep_config_dir(&self.config_dir) {
            trouble = Some(e);
        }
        if let Err(e) = self.lock.wipe() {
            trouble = Some(crate::i18n::err(&e));
        }
        // Fresh, empty stores in memory, as at a first launch. Nothing is
        // written until something is added.
        self.store = Store::open(&self.config_dir)
            .or_else(|_| Store::open(&fresh_recovery_dir(&self.config_dir)))
            .unwrap_or_else(|_| unreachable!());
        self.signing_store = agepony_core::signing::store::SigningStore::open(&self.config_dir)
            .or_else(|_| {
                agepony_core::signing::store::SigningStore::open(&fresh_recovery_dir(
                    &self.config_dir,
                ))
            })
            .unwrap_or_else(|_| unreachable!());
        self.signers = agepony_core::signing::signers::Signers::default();
        self.book = Book::default();
        self.lock_broken = None;
        self.locked = false;
        self.lock_message = None;

        // Every remembered choice back to its default.
        self.files = FilesState::default();
        self.text = TextState::default();
        self.identities = IdentitiesUi::default();
        self.recipients = RecipientsUi::default();
        self.sign = SignState::default();
        self.migrate = MigrateState::default();
        self.notes_ui = NotesUi::default();
        self.lock_ui = LockUi::default();
        self.verdict_names.clear();
        self.tab = Tab::default();
        self.age_mode = AgeMode::default();
        self.age_tab = AgeTab::default();
        self.id_family = IdFamily::default();
        self.id_section = IdSection::default();
        self.theme = ThemeChoice::default();
        self.theme_applied = false;
        self.allow_screenshots = false;
        self.capture_applied = None;
        self.status = None;
        self.forget_ui = true;
        self.mark_active();
        match agepony_core::notes::Notes::plain_key(&self.config_dir) {
            Ok(k) => self.open_notes(k),
            Err(e) => {
                self.notes = None;
                self.notes_error = Some(crate::i18n::err(&e));
            }
        }
        trouble
    }

    /// One attempt from the lock screen.
    pub fn try_unlock(&mut self) {
        let secret = std::mem::take(&mut self.lock_input);
        let now = agepony_core::clock::now_unix();
        let result = self.lock.attempt(&secret, now);
        drop(secret);
        // Right or wrong, nothing typed here stays in egui's history.
        self.forget_text_history();
        match result {
            Ok(agepony_core::lock::Attempt::Unlocked(key)) => {
                self.locked = false;
                self.lock_message = None;
                self.mark_active();
                self.open_notes(key);
            }
            Ok(agepony_core::lock::Attempt::Duress) => {
                // No message, no progress, nothing that says a wipe happened.
                let _ = self.wipe_everything();
            }
            Ok(agepony_core::lock::Attempt::Wrong { erase: true, .. }) => {
                let password = self.lock.kind() == Some(agepony_core::lock::SecretKind::Password);
                let _ = self.wipe_everything();
                let times = agepony_core::lock::ERASE_AFTER;
                self.status = Some(if password {
                    tf(
                        "The password was entered wrong {0} times, so everything in AgePony \
                         was erased.",
                        &[&times],
                    )
                } else {
                    tf(
                        "The PIN was entered wrong {0} times, so everything in AgePony was \
                         erased.",
                        &[&times],
                    )
                });
            }
            Ok(agepony_core::lock::Attempt::Wrong { failures, .. }) => {
                let password = self.lock.kind() == Some(agepony_core::lock::SecretKind::Password);
                let wrong = if password {
                    t("Wrong password.")
                } else {
                    t("Wrong PIN.")
                };
                let mut msg = wrong.to_owned();
                let wait = self.lock.remaining_wait(now);
                if wait > 0 {
                    // Two whole sentences side by side, each its own string.
                    msg = format!("{wrong} {}", try_again_in(wait));
                } else if self.lock.erase_after_failures() {
                    let left = agepony_core::lock::ERASE_AFTER.saturating_sub(failures);
                    msg = if password {
                        tf(
                            "Wrong password. {0} more wrong attempts erase everything.",
                            &[&left],
                        )
                    } else {
                        tf(
                            "Wrong PIN. {0} more wrong attempts erase everything.",
                            &[&left],
                        )
                    };
                }
                self.lock_message = Some(msg);
            }
            Ok(agepony_core::lock::Attempt::Wait(secs)) => {
                self.lock_message = Some(try_again_in(secs));
            }
            Err(e) => self.lock_message = Some(crate::i18n::err(&e)),
        }
    }

    /// Lock after the idle timeout. Input of any kind counts as activity;
    /// time away from the window does not, so leaving it unfocused for the
    /// timeout locks it too. The check comes before this frame's input is
    /// counted, so the first keypress or click after waking a sleeping
    /// computer locks rather than resets the timer.
    fn idle_lock(&mut self, ctx: &egui::Context) {
        if !self.lock.is_set() || self.locked {
            return;
        }
        let timeout = u64::from(self.lock.idle_minutes()) * 60;
        let idle = self.idle_secs();
        if idle >= timeout {
            self.lock_now();
            ctx.request_repaint();
            return;
        }
        let active = ctx.input(|i| !i.events.is_empty() || i.pointer.is_moving());
        if active {
            self.mark_active();
        }
        // Wake up when the timeout would pass, even with no input, and at
        // least every 15 seconds so a wake from sleep is noticed promptly.
        let left = if active { timeout } else { timeout - idle };
        ctx.request_repaint_after(std::time::Duration::from_secs(left.clamp(1, 15)));
    }

    /// Route files dropped onto the window.
    ///
    /// Everything goes to Files, whichever screen is open, and each file is
    /// grouped by reading its header rather than trusting its name. There is
    /// no mode to be in first, which was the point of merging the two panels.
    fn handle_drops(&mut self, ctx: &egui::Context) {
        let dropped: Vec<PathBuf> = ctx.input(|i| {
            i.raw
                .dropped_files
                .iter()
                .filter_map(|f| f.path.clone())
                .collect()
        });
        if dropped.is_empty() {
            return;
        }

        self.tab = Tab::Age;
        self.age_tab = AgeTab::Files;
        let added = crate::panels::files::add_paths(self, dropped);
        self.status = Some(match added {
            0 => t("Those files are already in the queue").to_owned(),
            n => tn(n, "Added {0} file", "Added {0} files"),
        });
    }

    /// Keyboard shortcuts.
    ///
    /// `Modifiers::COMMAND` is Cmd on macOS and Ctrl elsewhere, so this is one
    /// set of bindings that reads correctly on all three platforms.
    fn handle_shortcuts(&mut self, ctx: &egui::Context) {
        use egui::{Key, Modifiers};

        // Data-driven over Tab::ALL so ⌘1…⌘9 track the rail rather than a
        // hardcoded four. A tab past nine simply has no digit shortcut.
        const DIGIT_KEYS: [Key; 9] = [
            Key::Num1,
            Key::Num2,
            Key::Num3,
            Key::Num4,
            Key::Num5,
            Key::Num6,
            Key::Num7,
            Key::Num8,
            Key::Num9,
        ];
        for (i, tab) in Tab::ALL.iter().enumerate() {
            let Some(key) = DIGIT_KEYS.get(i) else { break };
            if ctx.input_mut(|inp| inp.consume_key(Modifiers::COMMAND, *key)) {
                self.tab = *tab;
            }
        }

        if ctx.input_mut(|i| i.consume_key(Modifiers::COMMAND, Key::O)) {
            self.choose_files();
        }

        if ctx.input_mut(|i| i.consume_key(Modifiers::COMMAND, Key::L)) {
            self.lock_now();
        }

        if ctx.input_mut(|i| i.consume_key(Modifiers::COMMAND, Key::Enter)) && self.tab == Tab::Age
        {
            match self.age_tab {
                AgeTab::Files => crate::panels::files::run_all(self, ctx.clone()),
                AgeTab::Text => crate::panels::text::run(self),
            }
        }

        if ctx.input_mut(|i| i.consume_key(Modifiers::NONE, Key::Escape)) {
            self.escape();
        }
    }

    /// One dialog, no filters: the probe decides what each file is, so there
    /// is no wrong dialog to have opened.
    pub(crate) fn choose_files(&mut self) {
        if let Some(files) = rfd::FileDialog::new().pick_files() {
            self.tab = Tab::Age;
            self.age_tab = AgeTab::Files;
            let added = crate::panels::files::add_paths(self, files);
            if added > 0 {
                self.status = None;
            }
        }
    }

    /// A folder to encrypt whole, as one archive.
    pub(crate) fn choose_folder(&mut self) {
        if let Some(dir) = rfd::FileDialog::new().pick_folder() {
            self.tab = Tab::Age;
            self.age_tab = AgeTab::Files;
            let added = crate::panels::files::add_paths(self, vec![dir]);
            if added > 0 {
                self.status = None;
            }
        }
    }

    /// Escape: back out of whatever is open, innermost first.
    fn escape(&mut self) {
        let mut cancelled = false;
        for job in [self.files.seal_job.as_ref(), self.files.open_job.as_ref()]
            .into_iter()
            .flatten()
            .filter(|j| j.in_flight())
        {
            job.cancel();
            cancelled = true;
        }
        if cancelled {
            return;
        }
        if self.identities.pending_port.is_some() {
            self.identities.pending_port = None;
            return;
        }
        if self.identities.deleting.is_some() {
            self.identities.deleting = None;
            return;
        }
        if self.identities.renaming.is_some() {
            self.identities.renaming = None;
            return;
        }
        if self.identities.ssh_deleting.is_some() {
            self.identities.ssh_deleting = None;
            return;
        }
        if self.identities.ssh_renaming.is_some() {
            self.identities.ssh_renaming = None;
            return;
        }
        if self.recipients.form_open {
            self.recipients.form_open = false;
            self.recipients.editing = None;
            return;
        }
        // On the Text screen, Escape wipes whatever secret is on show.
        if self.tab == Tab::Age
            && self.age_tab == AgeTab::Text
            && (!self.text.input.is_empty() || self.text.output.as_str().is_some())
        {
            self.text.clear_secrets();
            return;
        }
        self.status = None;
    }

    /// Wipe the Text screen's decrypted plaintext when the user navigates away,
    /// so a decrypted note does not sit on a screen the user is no longer on.
    fn wipe_text_plaintext_off_tab(&mut self) {
        if !(self.tab == Tab::Age && self.age_tab == AgeTab::Text)
            && self.text.output.is_plaintext()
        {
            self.text.output = TextOutput::Empty;
        }
        // Same for an open note.
        if self.tab != Tab::Notes && !matches!(self.notes_ui.view, NoteView::List) {
            self.notes_ui.clear_secrets();
            self.forget_text_history();
        }
    }

    /// A translucent overlay while files are held over the window.
    fn drop_hint(&self, ctx: &egui::Context) {
        let hovering = ctx.input(|i| !i.raw.hovered_files.is_empty());
        if !hovering {
            return;
        }

        let layer = egui::LayerId::new(egui::Order::Foreground, egui::Id::new("drop-hint"));
        let painter = ctx.layer_painter(layer);
        let rect = ctx.viewport_rect();
        painter.rect_filled(rect, 0.0, egui::Color32::from_black_alpha(170));

        // The shield, filled with the brand gradient. This is the one moment in
        // the app where the mark gets to be the whole interface.
        let side = (rect.height() * 0.34).clamp(120.0, 260.0);
        let shield = egui::Rect::from_center_size(
            rect.center() - egui::vec2(0.0, side * 0.14),
            egui::Vec2::splat(side),
        );
        crate::theme::draw_gradient_mark(&painter, shield);

        painter.text(
            egui::pos2(rect.center().x, shield.bottom() + 26.0),
            egui::Align2::CENTER_CENTER,
            t("Drop files here"),
            crate::theme::semibold(22.0),
            egui::Color32::WHITE,
        );
    }
}

impl eframe::App for App {
    fn save(&mut self, storage: &mut dyn eframe::Storage) {
        eframe::set_value(
            storage,
            PREFS_KEY,
            &Prefs {
                tab: self.tab,
                armor: self.files.armor,
                hide_name: self.files.hide_name,
                keep_tar: !self.files.unpack,
                decrypt_source: self.files.source,
                show_qr: self.identities.show_qr,
                theme: self.theme,
                allow_screenshots: self.allow_screenshots,
                language: self.language.clone(),
            },
        );
    }

    fn logic(&mut self, ctx: &egui::Context, frame: &mut eframe::Frame) {
        if std::mem::take(&mut self.forget_ui) {
            ctx.data_mut(egui::util::IdTypeMap::clear);
            self.forget_text = false;
            if let Some(storage) = frame.storage_mut() {
                self.save(storage);
                storage.flush();
            }
        }
        if std::mem::take(&mut self.forget_text) {
            ctx.data_mut(egui::util::IdTypeMap::remove_by_type::<egui::text_edit::TextEditState>);
        }
        if !self.theme_applied {
            self.theme.apply(ctx);
            self.theme_applied = true;
        }
        if self.capture_applied != Some(self.allow_screenshots) {
            // On failure (the window may not exist yet on the first frames) it
            // is retried next frame; the message is shown once per setting.
            match crate::platform::set_capture_protection(frame, !self.allow_screenshots) {
                Ok(()) => {
                    self.capture_applied = Some(self.allow_screenshots);
                    self.capture_error_shown = false;
                }
                Err(e) if !self.capture_error_shown => {
                    self.status =
                        Some(tf("Could not change screen capture protection: {0}", &[&e]));
                    self.capture_error_shown = true;
                }
                Err(_) => {}
            }
        }
        self.idle_lock(ctx);
        if self.locked {
            // Behind the lock nothing is routed: no drops, no shortcuts.
            return;
        }
        self.handle_drops(ctx);
        self.handle_shortcuts(ctx);
        self.wipe_text_plaintext_off_tab();

        // Drain worker updates before drawing, so this frame shows the newest
        // progress rather than last frame's. A finished job's results are
        // folded into the queue rows and the job dropped, so the rows carry
        // their own answers and a later run knows which are already settled.
        let mut changed = false;
        for which in [FileAction::Seal, FileAction::Open] {
            let slot = match which {
                FileAction::Seal => &mut self.files.seal_job,
                FileAction::Open => &mut self.files.open_job,
            };
            if let Some(job) = slot.as_mut() {
                changed |= job.drain();
            }
            if slot.as_ref().is_some_and(|j| j.finished) {
                if let Some(job) = match which {
                    FileAction::Seal => self.files.seal_job.take(),
                    FileAction::Open => self.files.open_job.take(),
                } {
                    let summary = self.files.absorb(job);
                    self.status = Some(summary);
                    changed = true;
                }
            }
        }
        // The migration batch drains on its own; its results are read live from
        // the job in the Settings section, and the summary lands in the status
        // bar when it finishes.
        if let Some(job) = self.migrate.job.as_mut() {
            if job.drain() {
                changed = true;
            }
            if job.finished {
                let summary = job.summary();
                self.status = Some(tf("Migration: {0}", &[&summary]));
            }
        }

        if changed {
            ctx.request_repaint();
        }

        self.drop_hint(ctx);
    }

    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        if self.locked {
            egui::CentralPanel::default().show(ui, |ui| panels::lock::show(self, ui));
            return;
        }
        // 112, not 180. The rail carries an icon over a centred label now, so it
        // needs less width, and the content pane is the thing that wanted the
        // room. Matches PGPony Desktop's RAIL_WIDTH so the two apps sit at the
        // same proportions.
        egui::Panel::left("sidebar")
            .exact_size(crate::theme::RAIL_WIDTH)
            .resizable(false)
            .show(ui, |ui| {
                crate::theme::rail_head(ui);
                for (i, tab) in Tab::ALL.into_iter().enumerate() {
                    let response =
                        crate::theme::rail_item(ui, tab.icon(), tab.label(), self.tab == tab)
                            .on_hover_text(format!("{}{}", command_symbol(), i + 1));
                    if response.clicked() {
                        self.tab = tab;
                    }
                }
                // The identity card. Everything here has to wrap rather than
                // measure to its natural width: the rail is 112px and an
                // identity called "Laptop classic" is wider than that at any
                // readable size. The badges are the bare ◆ for the same reason
                // -- "◆ quantum-safe" as a capsule does not fit, and a clipped
                // capsule reads as a rendering fault rather than as a label.
                ui.add_space(crate::theme::space::LG);
                ui.separator();
                ui.add_space(crate::theme::space::SM);
                crate::theme::section(ui, t("Identity"));
                match self.store.active() {
                    Some(entry) => {
                        ui.add(
                            egui::Label::new(
                                egui::RichText::new(&entry.label)
                                    .font(egui::FontId::proportional(12.5))
                                    .color(crate::theme::ink(ui)),
                            )
                            .wrap(),
                        );
                        ui.horizontal(|ui| {
                            if entry.kind.is_post_quantum() {
                                ui.colored_label(crate::theme::PQ_BADGE, "◆")
                                    .on_hover_text(t("Quantum-safe"));
                            }
                            if entry.encrypted {
                                ui.weak(t("passphrase"));
                            }
                        });
                    }
                    None => {
                        ui.weak(t("none yet"));
                    }
                }

                // Pinned to the foot of the sidebar. The bottom margin is not
                // decoration: without it the row sits flush against the window
                // edge and reads as clipped.
                // Appearance lives on the Settings destination now. The rail
                // held a stopgap cycling button while there was nowhere else
                // for it; a control that changes the whole window's look is a
                // setting, and the rail is for going places.
            });

        egui::Panel::bottom("status").show(ui, |ui| {
            ui.add_space(6.0);
            // The strip prefers live information over stale: what is running
            // now, else the last status line, else a quiet "Ready". Escape
            // clears the status; there is no button for it, because a footer
            // full of controls stops reading as a footer.
            let message = self
                .files
                .running_caption()
                .or_else(|| self.status.clone())
                .unwrap_or_else(|| t("Ready").to_owned());
            let detail = self.store.active().map_or_else(String::new, |e| {
                if e.kind.is_post_quantum() {
                    tf("{0} · quantum-safe", &[&e.label])
                } else {
                    e.label.clone()
                }
            });
            crate::theme::status_bar(ui, &message, &detail, false);
            ui.add_space(6.0);
        });

        egui::CentralPanel::default().show(ui, |ui| {
            // Leaving Settings ends a backup, a transfer or a receive session:
            // the port closes and what was typed is dropped.
            if self.tab != Tab::Settings && self.moving.view.is_some() {
                self.moving = crate::panels::moving::MovingUi::default();
                self.forget_text_history();
            }
            egui::ScrollArea::vertical().show(ui, |ui| match self.tab {
                Tab::Age => {
                    crate::theme::screen_head(
                        ui,
                        "AGE",
                        t("Encrypt and decrypt files and text with age."),
                        |_ui| {},
                    );
                    ui.push_id("age-mode", |ui| {
                        ui.set_max_width(260.0);
                        let selected = self.age_mode as usize;
                        if let Some(i) =
                            crate::theme::segmented(ui, &[t("Encrypt"), t("Decrypt")], selected)
                        {
                            self.age_mode = if i == 1 {
                                AgeMode::Decrypt
                            } else {
                                AgeMode::Encrypt
                            };
                        }
                    });
                    ui.add_space(crate::theme::space::SM);
                    ui.push_id("age-kind", |ui| {
                        ui.set_max_width(260.0);
                        let selected = self.age_tab as usize;
                        if let Some(i) =
                            crate::theme::segmented(ui, &[t("Files"), t("Text")], selected)
                        {
                            self.age_tab = if i == 1 { AgeTab::Text } else { AgeTab::Files };
                        }
                    });
                    ui.add_space(crate::theme::space::MD);
                    match (self.age_mode, self.age_tab) {
                        (AgeMode::Encrypt, AgeTab::Files) => panels::files::show_seal(self, ui),
                        (AgeMode::Decrypt, AgeTab::Files) => panels::files::show_open(self, ui),
                        (mode, AgeTab::Text) => {
                            let want_decrypt = mode == AgeMode::Decrypt;
                            if self.text.decrypt != want_decrypt {
                                self.text.decrypt = want_decrypt;
                                self.text.output = TextOutput::Empty;
                            }
                            panels::text::show(self, ui);
                        }
                    }
                }
                Tab::Sshsig => panels::sign::show(self, ui),
                Tab::Identities => {
                    crate::theme::screen_head(
                        ui,
                        t("Identities"),
                        t("Your age keys, SSH signing keys, recipients, and trusted signers."),
                        |_ui| {},
                    );
                    ui.push_id("id-family", |ui| {
                        ui.set_max_width(260.0);
                        let selected = self.id_family as usize;
                        if let Some(i) = crate::theme::segmented(ui, &["AGE", "SSHSIG"], selected) {
                            self.id_family = if i == 1 {
                                IdFamily::Sshsig
                            } else {
                                IdFamily::Age
                            };
                        }
                    });
                    ui.add_space(crate::theme::space::SM);
                    let public_label = if self.id_family == IdFamily::Age {
                        t("Recipients")
                    } else {
                        t("Signers")
                    };
                    ui.push_id("id-section", |ui| {
                        ui.set_max_width(260.0);
                        let selected = self.id_section as usize;
                        if let Some(i) =
                            crate::theme::segmented(ui, &[t("Identities"), public_label], selected)
                        {
                            self.id_section = if i == 1 {
                                IdSection::Public
                            } else {
                                IdSection::Identity
                            };
                        }
                    });
                    ui.add_space(crate::theme::space::MD);
                    match (self.id_family, self.id_section) {
                        (IdFamily::Age, IdSection::Identity) => {
                            panels::identities::show_age(self, ui);
                        }
                        (IdFamily::Age, IdSection::Public) => panels::recipients::show(self, ui),
                        (IdFamily::Sshsig, IdSection::Identity) => {
                            panels::identities::show_ssh(self, ui);
                        }
                        (IdFamily::Sshsig, IdSection::Public) => {
                            panels::sign::signers_screen(self, ui);
                        }
                    }
                }
                Tab::Notes => panels::notes::show(self, ui),
                Tab::Settings => panels::settings::show(self, ui),
            });
        });
    }
}

/// A short human label for an identity kind, used in more than one panel.
#[must_use]
pub fn kind_label(kind: Kind) -> &'static str {
    match kind {
        Kind::X25519 => t("classic"),
        Kind::PostQuantum => t("post-quantum"),
    }
}

/// "Too many wrong attempts. Try again in 5 minutes.", worded whole for each
/// unit. The steps are those of [`agepony_core::lock::describe_wait`].
fn try_again_in(secs: u64) -> String {
    let secs = secs.max(1);
    if secs < 90 {
        tn(
            usize::try_from(secs).unwrap_or(usize::MAX),
            "Too many wrong attempts. Try again in {0} second.",
            "Too many wrong attempts. Try again in {0} seconds.",
        )
    } else if secs < 3600 {
        tf(
            "Too many wrong attempts. Try again in {0} minutes.",
            &[&secs.div_ceil(60)],
        )
    } else {
        t("Too many wrong attempts. Try again in 1 hour.").to_owned()
    }
}

/// How to write the command modifier for this platform, for hover hints.
#[must_use]
pub fn command_symbol() -> &'static str {
    if cfg!(target_os = "macos") {
        "⌘"
    } else {
        t("Ctrl+")
    }
}

/// The file that keeps a second copy of AgePony from running. Lives in the
/// settings folder and survives a wipe (a fresh install has one too).
pub const INSTANCE_LOCK: &str = "instance.lock";

/// Where a store goes when the real one can't be opened, so the app still
/// runs without writing over the real index.
fn recovery_dir(config_dir: &std::path::Path) -> PathBuf {
    config_dir.join("recovery")
}

/// A recovery folder that does not exist yet (the usual one is unreadable
/// too), so opening a store there always succeeds.
fn fresh_recovery_dir(config_dir: &std::path::Path) -> PathBuf {
    config_dir.join(format!(
        "recovery-{}-{}",
        agepony_core::clock::now_unix(),
        std::process::id()
    ))
}

/// Remove everything in the settings folder except the instance lock.
fn sweep_config_dir(config_dir: &std::path::Path) -> Result<(), String> {
    let entries = match std::fs::read_dir(config_dir) {
        Ok(e) => e,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(format!("{}: {e}", config_dir.display())),
    };
    let mut trouble = Ok(());
    for entry in entries.flatten() {
        if entry.file_name() == INSTANCE_LOCK {
            continue;
        }
        let path = entry.path();
        let is_dir = entry.file_type().is_ok_and(|t| t.is_dir());
        let r = if is_dir {
            std::fs::remove_dir_all(&path)
        } else {
            std::fs::remove_file(&path)
        };
        if let Err(e) = r {
            trouble = Err(format!("{}: {e}", path.display()));
        }
    }
    trouble
}

/// The per-OS config directory for AgePony.
#[must_use]
pub fn config_dir() -> PathBuf {
    directories::ProjectDirs::from("se", "norsehor", "AgePony").map_or_else(
        || PathBuf::from(".agepony"),
        |d| d.config_dir().to_path_buf(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_wipe_sweep_leaves_only_the_instance_lock() {
        let dir = std::env::temp_dir().join(format!("agepony-sweep-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("notes/trash")).unwrap();
        std::fs::create_dir_all(dir.join("recovery")).unwrap();
        for f in [
            "identities.json",
            "recipients.json",
            "lock.json",
            "notes/index.bin",
            "notes/trash/n-001.age",
            INSTANCE_LOCK,
        ] {
            std::fs::write(dir.join(f), b"x").unwrap();
        }
        sweep_config_dir(&dir).unwrap();
        let left: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(left, vec![std::ffi::OsString::from(INSTANCE_LOCK)]);
        // A folder that is not there is already clean.
        sweep_config_dir(&dir.join("absent")).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
