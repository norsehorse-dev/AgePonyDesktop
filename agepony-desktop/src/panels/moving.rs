//! Moving keys (3.0.0 RC5): the full backup file, key transfer to and from
//! another device, and the paper backup. Reached from Settings.
//!
//! The same three things the phones have under Settings, in the same formats,
//! so a backup made on a phone restores here and the other way round.
//!
//! Every import on this screen goes through the same two steps: show exactly
//! what the file holds against what is already here, then merge. Nothing
//! already here is replaced, and an imported key never becomes the active
//! one.

use crate::app::App;
use crate::i18n::{t, tf, tn};
use crate::{qr, theme};
use age::secrecy::SecretString;
use agepony_core::moving::{self, Item, ItemState, Preview, Summary, Vault};
use agepony_core::portability::{self as p, records};
use agepony_core::transfer::{self, Invite, Listener};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::mpsc;
use zeroize::Zeroizing;

/// Which of the screens is showing.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum View {
    /// Back up everything to one file.
    Backup,
    /// Restore from a backup file.
    Restore,
    /// Receive keys from another device.
    Receive,
    /// Send keys to another device.
    Send,
    /// Print or restore a paper backup.
    Paper,
}

/// Something opened and waiting for the user to look at it and say yes.
struct Opened {
    incoming: p::Incoming,
    notes: Vec<records::Note>,
    settings: records::Settings,
    preview: Preview,
    /// For a transfer: the code to compare with the sending device.
    transfer_code: Option<String>,
    codes_match: bool,
    /// One tick per trusted signer. A transfer starts with none ticked.
    signer_ticks: Vec<bool>,
    apply_settings: bool,
    newer_format: bool,
}

/// A receive session: the one-time identity and, when the computer is on a
/// network, the listener.
struct Receive {
    identity: agepony_core::pq::Identity,
    recipient: String,
    /// What the other device scans or pastes.
    code: String,
    listener: Option<Listener>,
    qr: Option<qr::Rendered>,
    pasted: String,
}

/// What a finished send shows.
struct Sent {
    code: String,
    how: String,
}

/// The screen's state. Dropped whole when the app locks or the screen closes.
#[derive(Default)]
pub struct MovingUi {
    /// The open screen, if any.
    pub view: Option<View>,
    message: Option<(bool, String)>,
    /// Passphrase for keys that have their own.
    unlock: Zeroizing<String>,
    pass: Zeroizing<String>,
    confirm: Zeroizing<String>,
    opened: Option<Opened>,
    done: Option<Summary>,
    restore_file: Option<(std::path::PathBuf, Vec<u8>)>,
    receive: Option<Receive>,
    send_code: String,
    send_checked: bool,
    send_recipients: bool,
    send_signers: bool,
    send_job: Option<mpsc::Receiver<Result<(), String>>>,
    send_pending: Option<Sent>,
    sent: Option<Sent>,
    paper_plain: bool,
    paper_text: Zeroizing<String>,
}

impl MovingUi {
    /// Open one of the screens from a clean state.
    pub fn open(&mut self, view: View) {
        *self = Self {
            view: Some(view),
            send_recipients: true,
            send_signers: true,
            ..Self::default()
        };
    }

    fn say(&mut self, text: impl Into<String>) {
        self.message = Some((false, text.into()));
    }

    fn fail(&mut self, text: impl Into<String>) {
        self.message = Some((true, text.into()));
    }
}

fn secret(s: &str) -> SecretString {
    SecretString::from(s.to_owned())
}

fn optional(s: &str) -> Option<SecretString> {
    (!s.is_empty()).then(|| secret(s))
}

/// The settings a backup carries: only the ones that mean the same thing on
/// every platform.
fn settings_of(app: &App) -> records::Settings {
    records::Settings {
        armor: Some(app.files.armor),
        hide_file_name: Some(app.files.hide_name),
        ..records::Settings::default()
    }
}

macro_rules! vault {
    ($app:expr) => {
        Vault {
            store: &mut $app.store,
            signing: &mut $app.signing_store,
            book: &mut $app.book,
            signers: &mut $app.signers,
            notes: $app.notes.as_mut(),
        }
    };
}

/// The card on Settings that leads here.
pub fn entry_card(app: &mut App, ui: &mut egui::Ui) {
    theme::card(ui, |ui| {
        theme::section(ui, t("Move and back up keys"));
        ui.add_space(theme::space::SM);
        let rows: [(&str, &str, View); 5] = [
            (
                t("Back up everything…"),
                t(
                    "One passphrase-protected file with your keys, recipients, trusted signers and notes.",
                ),
                View::Backup,
            ),
            (
                t("Restore from a backup…"),
                t(
                    "From a file made here or by AgePony on a phone. Adds what is missing; replaces nothing.",
                ),
                View::Restore,
            ),
            (
                t("Receive keys…"),
                t("From AgePony on another device, over your network or as a file."),
                View::Receive,
            ),
            (
                t("Send keys…"),
                t("To AgePony on another device that is showing its receive code."),
                View::Send,
            ),
            (
                t("Paper backup…"),
                t("Print your age keys as a QR code and text, or type one back in."),
                View::Paper,
            ),
        ];
        for (label, detail, view) in rows {
            ui.horizontal(|ui| {
                if theme::secondary_button(ui, label).clicked() {
                    app.moving.open(view);
                }
                ui.weak(detail);
            });
            ui.add_space(theme::space::TIGHT);
        }
    });
}

/// Draw the open screen. Call only while `app.moving.view` is set.
pub fn show(app: &mut App, ui: &mut egui::Ui) {
    let Some(view) = app.moving.view else {
        return;
    };
    let (title, subtitle) = match view {
        View::Backup => (
            t("Back up everything"),
            t("Keys, recipients, trusted signers and notes in one protected file."),
        ),
        View::Restore => (
            t("Restore from a backup"),
            t("Adds what is missing. Nothing already here is replaced."),
        ),
        View::Receive => (t("Receive keys"), t("From AgePony on another device.")),
        View::Send => (t("Send keys"), t("To AgePony on another device.")),
        View::Paper => (t("Paper backup"), t("Your age keys on a sheet of paper.")),
    };
    let mut close = false;
    theme::screen_head(ui, title, subtitle, |ui| {
        if theme::secondary_button(ui, t("Back to Settings")).clicked() {
            close = true;
        }
    });
    if close {
        app.moving = MovingUi::default();
        app.forget_text_history();
        return;
    }

    if let Some((error, text)) = app.moving.message.clone() {
        theme::card(ui, |ui| {
            if error {
                ui.colored_label(theme::danger_ink(ui), text);
            } else {
                ui.label(text);
            }
        });
    }

    if let Some(done) = app.moving.done.clone() {
        summary_card(ui, &done);
        return;
    }
    if app.moving.opened.is_some() {
        review(app, ui);
        return;
    }
    match view {
        View::Backup => backup(app, ui),
        View::Restore => restore(app, ui),
        View::Receive => receive(app, ui),
        View::Send => send(app, ui),
        View::Paper => paper(app, ui),
    }
}

fn password(ui: &mut egui::Ui, value: &mut String, hint: &str) {
    ui.add(
        egui::TextEdit::singleline(value)
            .password(true)
            .hint_text(hint)
            .desired_width(280.0),
    );
}

/// The field for keys that have a passphrase of their own, shown only when
/// there are any.
fn unlock_field(app: &mut App, ui: &mut egui::Ui) {
    let locked = app.store.entries().iter().filter(|e| e.encrypted).count()
        + app
            .signing_store
            .entries()
            .iter()
            .filter(|e| e.encrypted)
            .count();
    if locked == 0 {
        return;
    }
    ui.add_space(theme::space::SM);
    ui.label(tn(
        locked,
        "{0} of your keys is protected by a passphrase of its own. To include it, enter it:",
        "{0} of your keys are protected by a passphrase of their own. To include them, enter it:",
    ));
    password(
        ui,
        &mut app.moving.unlock,
        t("Passphrase of the protected keys"),
    );
    ui.weak(t(
        "Keys it does not open are left out, and named afterwards. Inside the backup or \
         transfer they are protected by its passphrase or its one-time key instead.",
    ));
}

fn locked_note(locked: &[String]) -> String {
    if locked.is_empty() {
        String::new()
    } else {
        format!(
            " {}",
            tf(
                "Not included (passphrase needed): {0}.",
                &[&locked.join(", ")]
            )
        )
    }
}

// ---- backup ---------------------------------------------------------------

fn backup(app: &mut App, ui: &mut egui::Ui) {
    theme::card(ui, |ui| {
        theme::section(ui, t("Protect the backup"));
        ui.add_space(theme::space::SM);
        ui.label(t(
            "The backup is one age file under this passphrase. Anyone with the file and the \
             passphrase has your keys, and without the passphrase nobody can open it, you \
             included.",
        ));
        ui.add_space(theme::space::SM);
        password(ui, &mut app.moving.pass, t("Backup passphrase"));
        password(ui, &mut app.moving.confirm, t("Again"));
        let pass = app.moving.pass.as_str();
        if !pass.is_empty() && pass.chars().count() < 12 {
            ui.weak(t(
                "Short. Four or more random words make a much stronger passphrase.",
            ));
        }
        unlock_field(app, ui);
        if app.notes.is_none() && app.lock.is_set() {
            ui.add_space(theme::space::TIGHT);
            ui.weak(t("Notes are locked and will not be in this backup."));
        }
        ui.add_space(theme::space::SM);
        let ready = !app.moving.pass.is_empty() && *app.moving.pass == *app.moving.confirm;
        if !app.moving.confirm.is_empty() && !ready {
            ui.colored_label(
                theme::danger_ink(ui),
                t("The two passphrases are different."),
            );
        }
        if theme::primary_button_enabled(ui, t("Save backup…"), ready).clicked() {
            save_backup(app);
        }
    });
}

fn save_backup(app: &mut App) {
    let settings = settings_of(app);
    let unlock = optional(&app.moving.unlock);
    let made = moving::collect_backup(&mut vault!(app), unlock.as_ref(), &settings);
    let (backup, collected, notes) = match made {
        Ok(v) => v,
        Err(e) => {
            return app.moving.fail(tf(
                "Could not gather the backup: {0}",
                &[&crate::i18n::err(&e)],
            ));
        }
    };
    let sealed = match p::seal_backup(&backup, secret(&app.moving.pass)) {
        Ok(s) => s,
        Err(e) => {
            return app.moving.fail(tf(
                "Could not protect the backup: {0}",
                &[&crate::i18n::err(&e)],
            ));
        }
    };
    drop(backup);
    let Some(path) = rfd::FileDialog::new()
        .set_file_name(p::backup_file_name())
        .save_file()
    else {
        return;
    };
    match agepony_core::identity::write_private(&path, &sealed) {
        Ok(()) => {
            let parts = [
                tn(collected.keys, "{0} key", "{0} keys"),
                tn(collected.recipients, "{0} recipient", "{0} recipients"),
                tn(
                    collected.signers,
                    "{0} trusted signer",
                    "{0} trusted signers",
                ),
                tn(notes, "{0} note", "{0} notes"),
            ];
            let text = format!(
                "{}{}",
                tf("Saved {0}: {1}.", &[&path.display(), &parts.join(", ")]),
                locked_note(&collected.locked)
            );
            app.moving.open(View::Backup);
            app.moving.say(text);
            app.forget_text_history();
        }
        Err(e) => app.moving.fail(tf(
            "Could not write the backup: {0}",
            &[&crate::i18n::err(&e)],
        )),
    }
}

// ---- restore --------------------------------------------------------------

fn restore(app: &mut App, ui: &mut egui::Ui) {
    theme::card(ui, |ui| {
        theme::section(ui, t("The backup file"));
        ui.add_space(theme::space::SM);
        match app
            .moving
            .restore_file
            .as_ref()
            .map(|(path, _)| path.display().to_string())
        {
            None => {
                ui.label(t(
                    "Choose a backup made by AgePony here or on a phone. An identity file, \
                     plain or passphrase-protected, opens here too: every key in it is listed.",
                ));
                ui.add_space(theme::space::SM);
                if theme::primary_button(ui, t("Choose a backup file…")).clicked() {
                    choose_backup(app);
                }
            }
            Some(name) => {
                ui.label(egui::RichText::new(name).font(theme::semibold(13.0)));
                ui.add_space(theme::space::SM);
                password(ui, &mut app.moving.pass, t("Backup passphrase"));
                ui.add_space(theme::space::SM);
                ui.horizontal(|ui| {
                    let ready = !app.moving.pass.is_empty();
                    if theme::primary_button_enabled(ui, t("Open"), ready).clicked() {
                        open_backup(app);
                    }
                    if theme::secondary_button(ui, t("Choose another…")).clicked() {
                        choose_backup(app);
                    }
                });
            }
        }
    });
}

fn choose_backup(app: &mut App) {
    let Some(path) = rfd::FileDialog::new().pick_file() else {
        return;
    };
    match read_capped(&path) {
        Ok(bytes) => {
            // An identity file that is not encrypted needs no passphrase.
            if !agepony_core::identity::looks_encrypted(&bytes) {
                match std::str::from_utf8(&bytes) {
                    Ok(text) if text.contains("AGE-SECRET-KEY-") => {
                        let text = Zeroizing::new(text.to_owned());
                        return review_identity_file(app, &text);
                    }
                    _ => {
                        return app
                            .moving
                            .fail(t("That file is not an AgePony backup or an identity file."));
                    }
                }
            }
            app.moving.restore_file = Some((path, bytes));
            app.moving.message = None;
        }
        Err(why) => app.moving.fail(why),
    }
}

fn read_capped(path: &std::path::Path) -> Result<Vec<u8>, String> {
    let size = std::fs::metadata(path).map_err(|e| e.to_string())?.len();
    if size > p::MAX_BYTES as u64 {
        return Err(t("That file is too large to be an AgePony backup or transfer.").to_owned());
    }
    std::fs::read(path).map_err(|e| tf("Could not read the file: {0}", &[&e]))
}

fn open_backup(app: &mut App) {
    let Some((_, bytes)) = app.moving.restore_file.as_ref() else {
        return;
    };
    match p::open_backup(bytes, secret(&app.moving.pass)) {
        Ok(backup) => {
            let incoming = p::read_bundle(&backup.keys);
            let notes = p::read_notes(&backup.notes_json);
            let settings = p::read_settings(&backup.settings_json);
            let preview = moving::preview(&vault!(app), &incoming, &notes);
            let has_settings = settings.armor.is_some() || settings.hide_file_name.is_some();
            app.moving.opened = Some(Opened {
                // A backup is the user's own: its signers all come in.
                signer_ticks: vec![true; incoming.signers.len()],
                incoming,
                notes,
                settings,
                preview,
                transfer_code: None,
                codes_match: true,
                apply_settings: has_settings,
                newer_format: backup.newer_format,
            });
            app.moving.pass = Zeroizing::default();
            app.moving.message = None;
            app.forget_text_history();
        }
        Err(agepony_core::CoreError::Decrypt(_)) => app.moving.fail(t("Wrong passphrase.")),
        Err(e) => {
            // Not a backup. A passphrase-protected identity file (issue #18)
            // opens with the same passphrase and goes through the same review.
            let plain = agepony_core::decrypt::decrypt_bytes(
                bytes,
                agepony_core::decrypt::With::Passphrase(secret(&app.moving.pass)),
            );
            match plain.ok().and_then(|b| String::from_utf8(b.to_vec()).ok()) {
                Some(text) if text.contains("AGE-SECRET-KEY-") => {
                    let text = Zeroizing::new(text);
                    review_identity_file(app, &text);
                }
                _ => app.moving.fail(crate::i18n::err(&e)),
            }
        }
    }
}

/// Put the keys of an identity file up for review.
fn review_identity_file(app: &mut App, text: &str) {
    let incoming = moving::read_identity_file(text);
    if incoming.identities.is_empty() {
        return app.moving.fail(t("There is no age key in that file."));
    }
    let preview = moving::preview(&vault!(app), &incoming, &[]);
    app.moving.opened = Some(Opened {
        signer_ticks: Vec::new(),
        incoming,
        notes: Vec::new(),
        settings: records::Settings::default(),
        preview,
        transfer_code: None,
        codes_match: true,
        apply_settings: false,
        newer_format: false,
    });
    app.moving.pass = Zeroizing::default();
    app.moving.message = None;
    app.forget_text_history();
}

// ---- review and merge -----------------------------------------------------

fn state_words(state: ItemState) -> &'static str {
    match state {
        ItemState::New => t("will be added"),
        ItemState::Held => t("already here"),
        ItemState::Unsupported => t("not usable on a computer yet"),
        ItemState::Damaged => t("damaged, will be left out"),
    }
}

fn item_rows(ui: &mut egui::Ui, heading: &str, items: &[Item]) {
    if items.is_empty() {
        return;
    }
    ui.add_space(theme::space::SM);
    ui.label(egui::RichText::new(heading).font(theme::semibold(13.0)));
    for item in items {
        ui.horizontal(|ui| {
            ui.label(&item.name);
            ui.weak(format!("{} · {}", kind_of(item), state_words(item.state)));
        });
    }
}

/// An item's kind in the current language. The core's phrases are in the
/// catalog; a key type such as `ssh-ed25519` is shown as it is.
fn kind_of(item: &Item) -> String {
    let kind = crate::i18n::lookup(&item.kind).unwrap_or(&item.kind);
    if item.restricted {
        tf("{0}, with restrictions", &[&kind])
    } else {
        kind.to_owned()
    }
}

fn review(app: &mut App, ui: &mut egui::Ui) {
    let mut go = false;
    let mut cancel = false;
    let notes_locked = app.notes.is_none();
    let Some(opened) = app.moving.opened.as_mut() else {
        return;
    };

    if let Some(code) = opened.transfer_code.clone() {
        theme::card(ui, |ui| {
            theme::section(ui, t("Check the transfer code"));
            ui.add_space(theme::space::SM);
            ui.label(
                egui::RichText::new(&code)
                    .font(egui::FontId::new(22.0, egui::FontFamily::Monospace))
                    .color(theme::ink(ui)),
            );
            ui.add_space(theme::space::TIGHT);
            ui.label(t(
                "The sending device shows a transfer code after it sends. If the two are not \
                 the same, this is not the transfer you were sent: cancel.",
            ));
            ui.add_space(theme::space::TIGHT);
            ui.checkbox(
                &mut opened.codes_match,
                t("The code on the sending device is the same"),
            );
        });
    }

    theme::card(ui, |ui| {
        theme::section(ui, t("What it holds"));
        if opened.newer_format {
            ui.add_space(theme::space::TIGHT);
            ui.weak(t(
                "This backup was made by a newer AgePony. What this version understands is \
                 listed; anything else in it is left alone.",
            ));
        }
        item_rows(ui, t("Keys"), &opened.preview.keys);
        item_rows(ui, t("Recipients"), &opened.preview.recipients);
        item_rows(ui, t("Notes"), &opened.preview.notes);
        if notes_locked && !opened.preview.notes.is_empty() {
            ui.weak(t("Notes are locked here, so the notes will be left out."));
        }

        if !opened.preview.signers.is_empty() {
            ui.add_space(theme::space::SM);
            ui.label(egui::RichText::new(t("Trusted signers")).font(theme::semibold(13.0)));
            if opened.transfer_code.is_some() {
                ui.weak(t(
                    "A trusted signer decides whose signatures show as verified. Tick only \
                     the ones you mean to trust.",
                ));
            }
            for (item, tick) in opened
                .preview
                .signers
                .iter()
                .zip(opened.signer_ticks.iter_mut())
            {
                ui.horizontal(|ui| {
                    if item.state == ItemState::New {
                        ui.checkbox(tick, &item.name);
                    } else {
                        ui.label(&item.name);
                    }
                    ui.weak(format!("{} · {}", kind_of(item), state_words(item.state)));
                });
            }
        }

        if opened.settings.armor.is_some() || opened.settings.hide_file_name.is_some() {
            ui.add_space(theme::space::SM);
            ui.checkbox(
                &mut opened.apply_settings,
                t("Also take its settings for ASCII armor and hidden file names"),
            );
        }

        ui.add_space(theme::space::SM);
        ui.weak(t(
            "Nothing already here is replaced, and an imported key does not become your \
             active key.",
        ));
        ui.add_space(theme::space::SM);
        let any = opened.preview.new_count() > 0 || opened.apply_settings;
        ui.horizontal(|ui| {
            if theme::primary_button_enabled(ui, t("Import"), any && opened.codes_match).clicked() {
                go = true;
            }
            if theme::secondary_button(ui, t("Cancel")).clicked() {
                cancel = true;
            }
        });
        if !any {
            ui.weak(t("Everything in it is already here."));
        }
    });

    if cancel {
        let view = app.moving.view;
        app.moving = MovingUi::default();
        if let Some(view) = view {
            app.moving.open(view);
        }
    } else if go {
        merge(app);
    }
}

fn merge(app: &mut App) {
    let Some(opened) = app.moving.opened.take() else {
        return;
    };
    let ticks = opened.signer_ticks.clone();
    let result = moving::merge(
        &mut vault!(app),
        &opened.incoming,
        &opened.notes,
        &|i, _| ticks.get(i).copied().unwrap_or(false),
    );
    app.save_book();
    app.save_signers();
    if opened.apply_settings {
        if let Some(armor) = opened.settings.armor {
            app.files.armor = armor;
        }
        if let Some(hide) = opened.settings.hide_file_name {
            app.files.hide_name = hide;
        }
    }
    drop(opened);
    // The one-time identity and the listener have done their job.
    app.moving.receive = None;
    app.moving.restore_file = None;
    match result {
        Ok(summary) => {
            app.moving.message = None;
            app.moving.done = Some(summary);
        }
        Err(e) => app.moving.fail(tf(
            "The import stopped part way: {0}. What was added before that stays.",
            &[&crate::i18n::err(&e)],
        )),
    }
}

fn summary_card(ui: &mut egui::Ui, done: &Summary) {
    theme::card(ui, |ui| {
        theme::section(ui, t("Imported"));
        ui.add_space(theme::space::SM);
        let mut parts = Vec::new();
        if done.identities > 0 {
            parts.push(tn(done.identities, "{0} age key", "{0} age keys"));
        }
        if done.signing_keys > 0 {
            parts.push(tn(done.signing_keys, "{0} signing key", "{0} signing keys"));
        }
        if done.recipients > 0 {
            parts.push(tn(done.recipients, "{0} recipient", "{0} recipients"));
        }
        if done.signers > 0 {
            parts.push(tn(
                done.signers,
                "{0} trusted signer",
                "{0} trusted signers",
            ));
        }
        if done.notes > 0 {
            parts.push(tn(done.notes, "{0} note", "{0} notes"));
        }
        if parts.is_empty() {
            ui.label(t("Nothing new was added."));
        } else {
            ui.label(tf("Added {0}.", &[&parts.join(", ")]));
        }
        if done.held > 0 {
            ui.weak(tn(
                done.held,
                "{0} already here, left as it was.",
                "{0} already here, left as they were.",
            ));
        }
        if !done.left_out.is_empty() || done.notes_locked > 0 {
            ui.add_space(theme::space::SM);
            ui.label(t("Left out:"));
            for item in &done.left_out {
                let reason = crate::i18n::lookup(item.reason).unwrap_or(item.reason);
                let why = match item.kind {
                    Some(kind) => {
                        format!("{}, {reason}", crate::i18n::lookup(kind).unwrap_or(kind))
                    }
                    None => reason.to_owned(),
                };
                ui.weak(format!("{} ({why})", item.name));
            }
        }
        if done.notes_locked > 0 {
            ui.weak(tn(
                done.notes_locked,
                "{0} note was left out because notes are locked here.",
                "{0} notes were left out because notes are locked here.",
            ));
        }
        if done.identities > 0 {
            ui.add_space(theme::space::SM);
            ui.weak(t(
                "The imported keys are stored without a passphrase of their own. You can add \
                 one on the Identities screen.",
            ));
        }
    });
}

// ---- receive --------------------------------------------------------------

fn start_receive() -> Result<Receive, String> {
    let identity = agepony_core::identity::generate_pq().map_err(|e| crate::i18n::err(&e))?;
    let recipient = identity
        .to_public()
        .map_err(|e| crate::i18n::err(&e))?
        .to_string();
    let hosts = transfer::local_addresses();
    let token = transfer::new_token();
    let mut listener = None;
    let mut code = recipient.clone();
    if !hosts.is_empty() {
        // The listener only takes a transfer this session's key opens, so a
        // stray or hostile connection cannot use up the one slot.
        let key = identity.to_bech32().map_err(|e| crate::i18n::err(&e))?;
        let accept = move |sealed: &[u8]| {
            agepony_core::pq::Identity::from_bech32(&key)
                .is_ok_and(|id| p::open_transfer(sealed, &id).is_ok())
        };
        if let Ok(l) = Listener::open(IpAddr::V4(Ipv4Addr::UNSPECIFIED), token, accept) {
            code = Invite {
                recipient: recipient.clone(),
                token,
                port: l.port(),
                hosts: hosts.iter().map(ToString::to_string).collect(),
            }
            .encode();
            listener = Some(l);
        }
    }
    Ok(Receive {
        identity,
        recipient,
        code,
        listener,
        qr: None,
        pasted: String::new(),
    })
}

fn receive(app: &mut App, ui: &mut egui::Ui) {
    if app.moving.receive.is_none() {
        match start_receive() {
            Ok(r) => app.moving.receive = Some(r),
            Err(e) => {
                app.moving
                    .fail(tf("Could not start a receive session: {0}", &[&e]));
                return;
            }
        }
    }
    let mut arrived: Option<Vec<u8>> = None;
    let mut pick_file = false;
    let Some(session) = app.moving.receive.as_mut() else {
        return;
    };
    if let Some(listener) = session.listener.as_mut() {
        arrived = listener.take();
        ui.ctx()
            .request_repaint_after(std::time::Duration::from_millis(300));
    }
    if session.qr.is_none() {
        session.qr = qr::render(ui.ctx(), "receive-code", &session.code);
    }

    theme::card(ui, |ui| {
        theme::section(ui, t("1. Show this to the sending device"));
        ui.add_space(theme::space::SM);
        ui.label(t(
            "On the other device open AgePony, Settings, Send keys, and scan this code. Or \
             copy it and paste it there.",
        ));
        if let Some(rendered) = session.qr.as_ref() {
            ui.add_space(theme::space::SM);
            let size = rendered.preferred_size().max(420.0);
            ui.add(
                egui::Image::new(&rendered.texture)
                    .fit_to_exact_size(egui::vec2(size, size))
                    .texture_options(egui::TextureOptions::NEAREST),
            );
        }
        ui.add_space(theme::space::SM);
        if theme::secondary_button(ui, t("Copy the receive code")).clicked() {
            ui.ctx().copy_text(session.code.clone());
        }
        ui.add_space(theme::space::SM);
        ui.label(t("Confirmation code"));
        ui.label(
            egui::RichText::new(p::confirmation_code(&session.recipient))
                .font(egui::FontId::new(22.0, egui::FontFamily::Monospace))
                .color(theme::ink(ui)),
        );
        ui.weak(t(
            "The sending device shows the same code once it has read yours. If it shows a \
             different one, it read someone else's code: stop.",
        ));
        ui.add_space(theme::space::SM);
        if session.listener.is_some() {
            ui.weak(t(
                "Waiting for the transfer on your local network. This is the only time \
                 AgePony listens on the network, and it stops when you leave this screen. \
                 Only the encrypted transfer crosses the network.",
            ));
        } else {
            ui.weak(t(
                "This computer has no local network address, so the transfer comes as a \
                 file or as text: use step 2.",
            ));
        }
    });

    theme::card(ui, |ui| {
        theme::section(ui, t("2. Or bring the transfer over yourself"));
        ui.add_space(theme::space::SM);
        ui.label(t(
            "The sending device can save the transfer as a file or copy it as text. It only \
             opens in this receive session.",
        ));
        ui.add_space(theme::space::SM);
        if theme::secondary_button(ui, t("Choose the transfer file…")).clicked() {
            pick_file = true;
        }
        ui.add_space(theme::space::SM);
        ui.add(
            egui::TextEdit::multiline(&mut session.pasted)
                .hint_text("-----BEGIN AGE ENCRYPTED FILE-----")
                .desired_rows(3)
                .desired_width(f32::INFINITY)
                .font(egui::FontId::new(12.0, egui::FontFamily::Monospace)),
        );
        let has_text = session
            .pasted
            .contains("-----BEGIN AGE ENCRYPTED FILE-----");
        if theme::primary_button_enabled(ui, t("Open the pasted transfer"), has_text).clicked() {
            arrived = Some(session.pasted.trim().as_bytes().to_vec());
        }
    });

    if pick_file {
        if let Some(path) = rfd::FileDialog::new().pick_file() {
            match read_capped(&path) {
                Ok(bytes) => arrived = Some(bytes),
                Err(why) => app.moving.fail(why),
            }
        }
    }
    if let Some(sealed) = arrived {
        open_transfer(app, &sealed);
    }
}

fn open_transfer(app: &mut App, sealed: &[u8]) {
    let Some(session) = app.moving.receive.as_ref() else {
        return;
    };
    match p::open_transfer(sealed, &session.identity) {
        Ok(bundle) => {
            let incoming = p::read_bundle(&bundle);
            let preview = moving::preview(&vault!(app), &incoming, &[]);
            app.moving.opened = Some(Opened {
                signer_ticks: vec![false; incoming.signers.len()],
                incoming,
                notes: Vec::new(),
                settings: records::Settings::default(),
                preview,
                transfer_code: Some(p::transfer_code(sealed)),
                codes_match: false,
                apply_settings: false,
                newer_format: false,
            });
            app.moving.message = None;
            // The port closes as soon as a transfer is in hand.
            if let Some(session) = app.moving.receive.as_mut() {
                session.listener = None;
            }
        }
        Err(e) => app.moving.fail(crate::i18n::err(&e)),
    }
}

// ---- send -----------------------------------------------------------------

/// The recipient in a receive code: the code may be the whole invite or just
/// the recipient.
fn recipient_of(code: &str) -> Option<(String, Option<Invite>)> {
    let code: String = code.split_whitespace().collect();
    if Invite::is_invite(&code) {
        let invite = Invite::decode(&code).ok()?;
        agepony_core::recipient::parse(&invite.recipient).ok()?;
        return Some((invite.recipient.clone(), Some(invite)));
    }
    let lowered = code.to_lowercase();
    (lowered.starts_with("age1") && agepony_core::recipient::parse(&lowered).is_ok())
        .then_some((lowered, None))
}

fn send(app: &mut App, ui: &mut egui::Ui) {
    // A network send in progress.
    if let Some(job) = app.moving.send_job.as_ref() {
        match job.try_recv() {
            Ok(Ok(())) => {
                app.moving.send_job = None;
                app.moving.sent = app.moving.send_pending.take();
                app.moving.message = None;
            }
            Ok(Err(why)) => {
                app.moving.send_job = None;
                app.moving.send_pending = None;
                app.moving.fail(why);
            }
            Err(mpsc::TryRecvError::Empty) => {
                ui.ctx()
                    .request_repaint_after(std::time::Duration::from_millis(150));
            }
            Err(mpsc::TryRecvError::Disconnected) => {
                app.moving.send_job = None;
                app.moving.send_pending = None;
                app.moving.fail(t("The transfer stopped unexpectedly."));
            }
        }
    }

    if let Some(sent) = app.moving.sent.as_ref() {
        theme::card(ui, |ui| {
            theme::section(ui, t("Sent"));
            ui.add_space(theme::space::SM);
            ui.label(&sent.how);
            ui.add_space(theme::space::SM);
            ui.label(t("Transfer code"));
            ui.label(
                egui::RichText::new(&sent.code)
                    .font(egui::FontId::new(22.0, egui::FontFamily::Monospace))
                    .color(theme::ink(ui)),
            );
            ui.weak(t(
                "The receiving device shows a transfer code before it imports. Read this one \
                 out or compare the screens: they have to be the same.",
            ));
        });
        return;
    }

    let mut read_image = false;
    theme::card(ui, |ui| {
        theme::section(ui, t("1. The receive code"));
        ui.add_space(theme::space::SM);
        ui.label(t(
            "On the receiving device open AgePony, Settings, Receive keys. Copy its code and \
             paste it here, or load a screenshot or photo of its QR code.",
        ));
        ui.add_space(theme::space::SM);
        ui.add(
            egui::TextEdit::multiline(&mut app.moving.send_code)
                .hint_text("AGEPONY:XFER1/… or age1pq1…")
                .desired_rows(3)
                .desired_width(f32::INFINITY)
                .font(egui::FontId::new(12.0, egui::FontFamily::Monospace)),
        );
        if theme::secondary_button(ui, t("Read the code from an image…")).clicked() {
            read_image = true;
        }
    });
    if read_image {
        if let Some(path) = rfd::FileDialog::new()
            .add_filter(t("Images"), &["png", "jpg", "jpeg"])
            .pick_file()
        {
            match qr::decode_image(&path) {
                Some(text) => {
                    app.moving.send_code = text;
                    app.moving.send_checked = false;
                    app.moving.message = None;
                }
                None => app.moving.fail(t(
                    "No QR code could be read from that image. Try a screenshot, or a photo \
                     taken straight on with the whole code in frame.",
                )),
            }
        }
    }

    let Some((recipient, invite)) = recipient_of(&app.moving.send_code) else {
        if !app.moving.send_code.trim().is_empty() {
            theme::card(ui, |ui| {
                ui.colored_label(
                    theme::danger_ink(ui),
                    t("That is not a receive code from AgePony, or part of it is missing."),
                );
            });
        }
        return;
    };

    let busy = app.moving.send_job.is_some();
    let mut how: Option<u8> = None;
    theme::card(ui, |ui| {
        theme::section(ui, t("2. Check it is the right device"));
        ui.add_space(theme::space::SM);
        ui.label(
            egui::RichText::new(p::confirmation_code(&recipient))
                .font(egui::FontId::new(22.0, egui::FontFamily::Monospace))
                .color(theme::ink(ui)),
        );
        ui.checkbox(
            &mut app.moving.send_checked,
            t("The receiving device shows the same confirmation code"),
        );
    });
    theme::card(ui, |ui| {
        theme::section(ui, t("3. Send"));
        ui.add_space(theme::space::SM);
        ui.label(tf(
            "Your {0} age keys and {1} signing keys are sent, encrypted so that only that \
             receive session can open them.",
            &[
                &app.store.entries().len(),
                &app.signing_store.entries().len(),
            ],
        ));
        ui.checkbox(
            &mut app.moving.send_recipients,
            t("Also send saved recipients"),
        );
        ui.checkbox(&mut app.moving.send_signers, t("Also send trusted signers"));
        unlock_field(app, ui);
        ui.add_space(theme::space::SM);
        let ready = app.moving.send_checked && !busy;
        ui.horizontal(|ui| {
            if invite.as_ref().is_some_and(|i| !i.hosts.is_empty())
                && theme::primary_button_enabled(ui, t("Send over the network"), ready).clicked()
            {
                how = Some(0);
            }
            if ready && theme::secondary_button(ui, t("Save as a file…")).clicked() {
                how = Some(1);
            }
            if ready && theme::secondary_button(ui, t("Copy as text")).clicked() {
                how = Some(2);
            }
        });
        if busy {
            ui.weak(t("Sending…"));
        }
    });

    let Some(how) = how else {
        return;
    };
    let unlock = optional(&app.moving.unlock);
    let collected = moving::collect_parts(
        &vault!(app),
        unlock.as_ref(),
        app.moving.send_recipients,
        app.moving.send_signers,
    );
    let sealed = collected.and_then(|c| {
        let sealed = p::seal_transfer(&c.bundle, &recipient)?;
        Ok((sealed, c.keys, c.locked))
    });
    let (sealed, keys, locked) = match sealed {
        Ok(v) => v,
        Err(e) => {
            return app.moving.fail(tf(
                "Could not make the transfer: {0}",
                &[&crate::i18n::err(&e)],
            ));
        }
    };
    let code = p::transfer_code(&sealed);
    let tail = locked_note(&locked);
    match how {
        0 => {
            let Some(invite) = invite else { return };
            let (tx, rx) = mpsc::channel();
            let ctx = ui.ctx().clone();
            std::thread::spawn(move || {
                let result =
                    transfer::send(&invite, &sealed, p::APP_NAME).map_err(|e| crate::i18n::err(&e));
                let _ = tx.send(result);
                ctx.request_repaint();
            });
            app.moving.send_job = Some(rx);
            app.moving.send_pending = Some(Sent {
                code,
                how: format!(
                    "{}{tail}",
                    tn(
                        keys,
                        "{0} key was delivered over the network.",
                        "{0} keys were delivered over the network.",
                    )
                ),
            });
        }
        1 => {
            let Some(path) = rfd::FileDialog::new()
                .set_file_name("agepony-transfer.age")
                .save_file()
            else {
                return;
            };
            match agepony_core::identity::write_private(&path, &sealed) {
                Ok(()) => {
                    let saved = if keys == 1 {
                        tf(
                            "{0} key was saved to {1}. Bring that file to the receiving \
                             device; only its open receive session can read it.",
                            &[&keys, &path.display()],
                        )
                    } else {
                        tf(
                            "{0} keys were saved to {1}. Bring that file to the receiving \
                             device; only its open receive session can read it.",
                            &[&keys, &path.display()],
                        )
                    };
                    app.moving.sent = Some(Sent {
                        code,
                        how: format!("{saved}{tail}"),
                    });
                }
                Err(e) => app.moving.fail(tf(
                    "Could not write the file: {0}",
                    &[&crate::i18n::err(&e)],
                )),
            }
        }
        _ => match p::armor(&sealed) {
            Ok(text) => {
                ui.ctx().copy_text(text);
                app.moving.sent = Some(Sent {
                    code,
                    how: format!(
                        "{}{tail}",
                        tn(
                            keys,
                            "{0} key was copied as text. Paste it on the receiving device; \
                             only its open receive session can read it.",
                            "{0} keys were copied as text. Paste it on the receiving device; \
                             only its open receive session can read it.",
                        )
                    ),
                });
            }
            Err(e) => app.moving.fail(crate::i18n::err(&e)),
        },
    }
}

// ---- paper ----------------------------------------------------------------

fn paper(app: &mut App, ui: &mut egui::Ui) {
    theme::card(ui, |ui| {
        theme::section(ui, t("Make a paper backup"));
        ui.add_space(theme::space::SM);
        ui.label(t(
            "A sheet with your age keys as a QR code and as text. SSH signing keys are not \
             on it. Protected with a passphrase, the sheet is an ordinary age file: AgePony \
             on any device restores it, and so does age -d.",
        ));
        ui.add_space(theme::space::SM);
        if !app.moving.paper_plain {
            password(ui, &mut app.moving.pass, t("Passphrase for the sheet"));
            password(ui, &mut app.moving.confirm, t("Again"));
        }
        ui.checkbox(
            &mut app.moving.paper_plain,
            t("No passphrase: anyone who sees the sheet has the keys"),
        );
        unlock_field(app, ui);
        ui.add_space(theme::space::SM);
        let ready = app.moving.paper_plain
            || (!app.moving.pass.is_empty() && *app.moving.pass == *app.moving.confirm);
        if theme::primary_button_enabled(ui, t("Save the sheet as a PDF…"), ready).clicked() {
            save_paper(app);
        }
        ui.weak(t(
            "The PDF holds your keys. Print it, then delete it and empty the trash; a \
             printer on a network or with a hard disk may keep a copy too.",
        ));
    });

    theme::card(ui, |ui| {
        theme::section(ui, t("Restore from a paper backup"));
        ui.add_space(theme::space::SM);
        ui.label(t(
            "Type or paste the text from the sheet, or load a scan or photo of its QR code.",
        ));
        ui.add_space(theme::space::SM);
        ui.add(
            egui::TextEdit::multiline(&mut *app.moving.paper_text)
                .hint_text("-----BEGIN AGE ENCRYPTED FILE----- or AGE-SECRET-KEY-1…")
                .desired_rows(5)
                .desired_width(f32::INFINITY)
                .font(egui::FontId::new(12.0, egui::FontFamily::Monospace)),
        );
        let sealed = p::paper_is_sealed(&app.moving.paper_text);
        if sealed {
            // Its own field: the passphrase above is for making a sheet.
            password(ui, &mut app.moving.unlock, t("Passphrase of the sheet"));
        }
        ui.add_space(theme::space::SM);
        ui.horizontal(|ui| {
            let ready = !app.moving.paper_text.trim().is_empty()
                && (!sealed || !app.moving.unlock.is_empty());
            if theme::primary_button_enabled(ui, t("Open"), ready).clicked() {
                open_paper(app);
            }
            if theme::secondary_button(ui, t("Read the QR code from an image…")).clicked() {
                if let Some(path) = rfd::FileDialog::new()
                    .add_filter(t("Images"), &["png", "jpg", "jpeg"])
                    .pick_file()
                {
                    match qr::decode_image(&path) {
                        Some(text) => {
                            app.moving.paper_text = Zeroizing::new(text);
                            app.moving.message = None;
                        }
                        None => app.moving.fail(t(
                            "No QR code could be read from that image. A flat scan works \
                             best; the text on the sheet can always be typed in instead.",
                        )),
                    }
                }
            }
        });
    });
}

fn save_paper(app: &mut App) {
    let unlock = optional(&app.moving.unlock);
    let (identity_file, count, locked) = moving::paper_text(&app.store, unlock.as_ref());
    if count == 0 {
        return app.moving.fail(format!(
            "{}{}",
            t("There are no age keys to put on the sheet."),
            locked_note(&locked)
        ));
    }
    let text: Zeroizing<String> = if app.moving.paper_plain {
        identity_file
    } else {
        match p::seal_paper(&identity_file, secret(&app.moving.pass)) {
            Ok(armored) => Zeroizing::new(armored),
            Err(e) => {
                return app.moving.fail(tf(
                    "Could not protect the sheet: {0}",
                    &[&crate::i18n::err(&e)],
                ));
            }
        }
    };
    let code = qr::modules_exact(&text);
    let mut notes = vec![
        format!(
            "{count} age {} from AgePony Desktop, {}.",
            if count == 1 { "key" } else { "keys" },
            agepony_core::clock::now_rfc3339()
                .get(..10)
                .unwrap_or_default()
        ),
        if app.moving.paper_plain {
            "NOT protected: anyone who reads this sheet has the keys.".to_owned()
        } else {
            "Protected by a passphrase that is not on this sheet. Without it the sheet is useless."
                .to_owned()
        },
        "To restore: AgePony, Settings, Paper backup, then scan the code or type the text."
            .to_owned(),
    ];
    if code.is_none() {
        notes.push("Too many keys for one QR code: restore by typing the text.".to_owned());
    }
    let bytes = Zeroizing::new(crate::paper::pdf(&crate::paper::Sheet {
        title: "AgePony paper backup",
        notes: &notes,
        text: &text,
        qr: code.as_ref().map(|(n, dark)| (*n, dark.as_slice())),
    }));
    let Some(path) = rfd::FileDialog::new()
        .set_file_name("agepony-paper-backup.pdf")
        .save_file()
    else {
        return;
    };
    match agepony_core::identity::write_private(&path, &bytes) {
        Ok(()) => {
            let saved = if count == 1 {
                tf("Saved {0} with {1} age key.", &[&path.display(), &count])
            } else {
                tf("Saved {0} with {1} age keys.", &[&path.display(), &count])
            };
            let said = format!("{saved}{}", locked_note(&locked));
            app.moving.open(View::Paper);
            app.moving.say(said);
            app.forget_text_history();
        }
        Err(e) => app
            .moving
            .fail(tf("Could not write the PDF: {0}", &[&crate::i18n::err(&e)])),
    }
}

fn open_paper(app: &mut App) {
    let text = app.moving.paper_text.clone();
    let identity_file: Zeroizing<String> = if p::paper_is_sealed(&text) {
        match p::open_paper(&text, secret(&app.moving.unlock)) {
            Ok(t) => t,
            Err(agepony_core::CoreError::Decrypt(_)) => {
                return app.moving.fail(t("Wrong passphrase."));
            }
            Err(_) => {
                return app.moving.fail(t(
                    "The backup text is damaged or incomplete. Check it against the sheet, \
                     line by line.",
                ));
            }
        }
    } else {
        text
    };
    review_identity_file(app, &identity_file);
    if app.moving.opened.is_none() {
        return;
    }
    app.moving.paper_text = Zeroizing::default();
    app.moving.unlock = Zeroizing::default();
    app.moving.message = None;
    app.forget_text_history();
}
