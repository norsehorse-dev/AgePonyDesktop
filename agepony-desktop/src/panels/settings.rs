//! The Settings screen: appearance, storage, and what this build is.
//!
//! Everything here used to live in a corner somewhere. Appearance was a
//! control wedged into the sidebar foot, which clipped its labels the moment
//! the rail narrowed; the storage path only appeared in a status line on the
//! Identities screen; the version existed only on the command line. A settings
//! screen is where people look for all three, so that is where they are.

use crate::app::{App, ThemeChoice};
use crate::{tasks, theme};

/// Draw the screen.
pub fn show(app: &mut App, ui: &mut egui::Ui) {
    if app.moving.view.is_some() {
        crate::panels::moving::show(app, ui);
        return;
    }
    theme::screen_head(
        ui,
        "Settings",
        "Appearance, where your keys live, and what this build is.",
        |_ui| {},
    );

    // ---- appearance ------------------------------------------------------
    theme::card(ui, |ui| {
        theme::section(ui, "Appearance");
        ui.add_space(theme::space::SM);
        ui.scope(|ui| {
            ui.set_max_width(340.0);
            let selected = ThemeChoice::ALL
                .iter()
                .position(|c| *c == app.theme)
                .unwrap_or(0);
            let labels: Vec<&str> = ThemeChoice::ALL.iter().map(|c| c.label()).collect();
            if let Some(i) = theme::segmented(ui, &labels, selected) {
                if let Some(choice) = ThemeChoice::ALL.get(i) {
                    app.theme = *choice;
                    choice.apply(ui.ctx());
                }
            }
        });
        ui.add_space(theme::space::TIGHT);
        ui.weak("Auto follows the system. The choice is remembered.");
    });

    // ---- app lock --------------------------------------------------------
    app_lock_section(app, ui);

    // ---- privacy ---------------------------------------------------------
    theme::card(ui, |ui| {
        theme::section(ui, "Screenshots");
        ui.add_space(theme::space::SM);
        if crate::platform::capture_protection_supported() {
            ui.checkbox(
                &mut app.allow_screenshots,
                "Allow screenshots and screen sharing",
            );
            ui.add_space(theme::space::TIGHT);
            ui.weak(
                "Off by default: screenshots, screen recordings and screen sharing show the \
                 AgePony window as blank, so a decrypted note or a key doesn't end up in one \
                 by accident. It asks the system politely; it can't stop software that \
                 ignores the request, and some newer macOS capture tools do.",
            );
        } else {
            ui.weak(
                "Linux has no way for an app to keep its window out of screenshots or screen \
                 sharing, under X11 or Wayland, so AgePony can't offer this here.",
            );
        }
    });

    // ---- storage ---------------------------------------------------------
    theme::card(ui, |ui| {
        theme::section(ui, "Storage");
        ui.add_space(theme::space::SM);
        ui.label(
            egui::RichText::new(app.config_dir.display().to_string())
                .font(egui::FontId::new(12.0, egui::FontFamily::Monospace))
                .color(theme::ink(ui)),
        );
        ui.add_space(theme::space::TIGHT);
        ui.weak(
            "Identity files, the identity index, the recipient book, and the window \
             preferences. Identity files are written readable by you alone; back this \
             folder up and you have backed up your keys.",
        );
        ui.add_space(theme::space::SM);
        if theme::secondary_button(ui, "Show in folder").clicked() {
            tasks::reveal(&app.config_dir.join("identities.json"));
        }
    });

    // ---- backup, transfer, paper ----------------------------------------
    crate::panels::moving::entry_card(app, ui);

    // ---- migration -------------------------------------------------------
    migration_section(app, ui);

    // ---- about -----------------------------------------------------------
    theme::card(ui, |ui| {
        theme::section(ui, "About");
        ui.add_space(theme::space::SM);
        ui.label(
            egui::RichText::new(format!("AgePony Desktop {}", env!("CARGO_PKG_VERSION")))
                .font(theme::semibold(14.0))
                .color(theme::ink(ui)),
        );
        ui.add_space(theme::space::TIGHT);
        ui.weak(
            "age encryption with post-quantum recipients, interoperable with AgePony \
             on iOS and Android, with rage, and with the reference age CLI.",
        );
        ui.add_space(theme::space::SM);
        ui.horizontal(|ui| {
            ui.hyperlink_to("agepony.com/desktop", "https://agepony.com/desktop");
            ui.label("·");
            ui.hyperlink_to(
                "Source on GitHub",
                "https://github.com/norsehorse-dev/AgePonyDesktop",
            );
        });
        ui.add_space(theme::space::TIGHT);
        ui.weak("Apache-2.0.");
    });

    // ---- help ------------------------------------------------------------
    help_section(ui);

    // ---- security --------------------------------------------------------
    security_section(ui);

    // ---- licenses --------------------------------------------------------
    licenses_section(ui);

    // ---- panic wipe ------------------------------------------------------
    panic_wipe_section(app, ui);

    // ---- the family ------------------------------------------------------
    theme::card(ui, |ui| {
        theme::section(ui, "More from NorseHorse");
        ui.add_space(theme::space::SM);
        for app_link in FAMILY {
            family_row(ui, app_link);
        }
        ui.add_space(theme::space::SM);
        ui.horizontal(|ui| {
            ui.label(
                egui::RichText::new("Every Pony app on one page:")
                    .font(egui::FontId::proportional(12.5))
                    .color(ui.visuals().weak_text_color()),
            );
            ui.hyperlink_to("pony.norsehor.se", "https://pony.norsehor.se");
        });
        ui.add_space(theme::space::TIGHT);
        ui.weak(
            "Links open in your browser. The app itself never makes a network \
             request — these are addresses, not connections.",
        );
    });
}

/// Plain-language FAQ, the desktop counterpart of the Android Help screen.
fn help_section(ui: &mut egui::Ui) {
    const FAQ: &[(&str, &str)] = &[
        (
            "What is age, and what is AgePony?",
            "age is a modern, open file-encryption format: small, audited, and free of \
             the legacy baggage of older tools. AgePony Desktop is an age app for your \
             computer. Files it writes are ordinary age files that the age CLI, rage, and \
             AgePony on iOS and Android all open.",
        ),
        (
            "What is a recipient?",
            "A recipient is someone you encrypt to, named by their public key (an age1... \
             string or an SSH public key). Save a recipient once and you can encrypt to \
             them any time. You never need their private key, only the public one they share.",
        ),
        (
            "Passphrase or key: which should I use?",
            "A key (an identity) is best when you encrypt to yourself or to people you \
             exchange keys with: nothing to remember. A passphrase is best for a one-off \
             file you hand to someone who does not use age. They only need the word.",
        ),
        (
            "What does armor do?",
            "Armor writes the encrypted file as plain text you can paste into a message, \
             instead of raw bytes. It is a little larger. Leave it off for files you send \
             as attachments.",
        ),
        (
            "I encrypted several files at once. Where did they go?",
            "Encrypting more than one file packs them into a single archive so it travels \
             as one file. Decrypting it offers to extract the files back into a folder. A \
             single file encrypts and decrypts on its own.",
        ),
        (
            "Can these files be opened without AgePony?",
            "Yes. AgePony writes standard age files, so the age CLI, rage, and other age \
             tools open them with the matching key or passphrase. You are not locked in.",
        ),
        (
            "What happens if I delete an identity?",
            "An identity holds a private key. Deleting it moves it to Recently deleted for \
             a while so you can restore it, but once it is gone for good it cannot be \
             recovered, and neither can the files encrypted to it. Export a copy you keep \
             somewhere safe if it matters.",
        ),
        (
            "What is a post-quantum identity?",
            "It is a hybrid identity combining classic X25519 with ML-KEM, designed to \
             resist future quantum computers, and still interoperable with age tools that \
             support the hybrid recipient.",
        ),
    ];
    theme::card(ui, |ui| {
        theme::section(ui, "Help");
        ui.add_space(theme::space::SM);
        ui.weak("Short answers to the things people ask most.");
        ui.add_space(theme::space::SM);
        for (q, a) in FAQ {
            egui::CollapsingHeader::new(*q).show(ui, |ui| {
                ui.weak(*a);
            });
        }
    });
}

/// A consolidated account of what the app protects and what it does not do.
fn security_section(ui: &mut egui::Ui) {
    const BLOCKS: &[(&str, &str)] = &[
        (
            "Everything stays on this computer",
            "AgePony makes no network requests at all. Encryption, decryption, and your \
             keys never leave the machine. The links on this screen open your browser; the \
             app itself never connects.",
        ),
        (
            "The age format and its algorithms",
            "Recipients use X25519, the payload uses ChaCha20-Poly1305, and a passphrase \
             uses scrypt. Post-quantum identities add ML-KEM to the key exchange. These are \
             the same choices the age CLI makes.",
        ),
        (
            "Your keys at rest",
            "Identity files live in your config folder, written readable by you alone. You \
             can protect an identity with a passphrase so the file itself is encrypted.",
        ),
        (
            "The panic wipe",
            "Settings has a guarded wipe that removes every identity and its key file at \
             once, for the moment you need the app to come up empty.",
        ),
    ];
    const NOT_DOING: &[&str] = &[
        "It does not back your keys up anywhere. Back up your config folder, or the keys live only on this machine.",
        "It cannot recover a private key you have deleted for good.",
        "It sends no analytics or telemetry, ever.",
        "It cannot protect files after they leave AgePony, or defend a computer already compromised at the system level.",
    ];
    theme::card(ui, |ui| {
        theme::section(ui, "How AgePony protects your files");
        ui.add_space(theme::space::SM);
        for (title, body) in BLOCKS {
            ui.label(
                egui::RichText::new(*title)
                    .font(theme::semibold(14.0))
                    .color(theme::ink(ui)),
            );
            ui.add_space(theme::space::TIGHT);
            ui.weak(*body);
            ui.add_space(theme::space::SM);
        }
        ui.label(
            egui::RichText::new("What AgePony does not do")
                .font(theme::semibold(14.0))
                .color(theme::ink(ui)),
        );
        ui.add_space(theme::space::TIGHT);
        for line in NOT_DOING {
            ui.weak(format!("\u{2022}  {line}"));
        }
    });
}

/// Third-party notices for the crates the app builds on.
fn licenses_section(ui: &mut egui::Ui) {
    const CRATES: &[(&str, &str)] = &[
        ("age, zeroize (the age implementation)", "MIT or Apache-2.0"),
        ("egui, eframe (the user interface)", "MIT or Apache-2.0"),
        ("serde, serde_json", "MIT or Apache-2.0"),
        ("qrcode", "MIT or Apache-2.0"),
        ("rfd, directories, anyhow", "MIT or Apache-2.0"),
    ];
    theme::card(ui, |ui| {
        theme::section(ui, "Open-source licenses");
        ui.add_space(theme::space::SM);
        ui.weak(
            "AgePony Desktop is open source under Apache-2.0 (see the bundled NOTICE), and \
             builds on these crates, each under its own license. Full license texts are \
             available from every project.",
        );
        ui.add_space(theme::space::SM);
        for (name, license) in CRATES {
            ui.label(
                egui::RichText::new(*name)
                    .font(theme::semibold(13.0))
                    .color(theme::ink(ui)),
            );
            ui.weak(*license);
            ui.add_space(theme::space::TIGHT);
        }
    });
}

/// The "upgrade to quantum-safe" batch: re-encrypt existing age files to a
/// post-quantum identity, keeping the originals.
fn migration_section(app: &mut App, ui: &mut egui::Ui) {
    theme::card(ui, |ui| {
        theme::section(ui, "Upgrade files to quantum-safe");
        ui.add_space(theme::space::SM);
        ui.weak(
            "Re-encrypt existing age files to a quantum-safe identity. AgePony decrypts each \
             with your identities (or the passphrase below) and writes a new copy to a folder \
             you choose. The originals are left where they are.",
        );
        ui.add_space(theme::space::SM);

        let pq: Vec<(String, String)> = app
            .store
            .entries()
            .iter()
            .filter(|e| e.kind.is_post_quantum())
            .map(|e| (e.id.clone(), e.label.clone()))
            .collect();

        if pq.is_empty() {
            ui.colored_label(
                theme::danger_ink(ui),
                "No quantum-safe identity yet. Create one on Identities (Generate → Quantum-safe), \
                 then come back.",
            );
            return;
        }

        theme::section(ui, "Quantum-safe identity");
        if app.migrate.target_id.is_none() {
            app.migrate.target_id = pq.first().map(|(id, _)| id.clone());
        }
        for (id, label) in &pq {
            let selected = app.migrate.target_id.as_deref() == Some(id);
            if ui.radio(selected, label).clicked() {
                app.migrate.target_id = Some(id.clone());
            }
        }

        ui.add_space(theme::space::SM);
        ui.horizontal(|ui| {
            if theme::secondary_button(ui, "Choose files…").clicked() {
                if let Some(files) = rfd::FileDialog::new().pick_files() {
                    app.migrate.files = files;
                    app.migrate.root = None;
                    app.migrate.found = None;
                }
            }
            if theme::secondary_button(ui, "Choose a folder…").clicked() {
                if let Some(dir) = rfd::FileDialog::new().pick_folder() {
                    choose_migration_folder(app, dir);
                }
            }
            ui.weak(match app.migrate.files.len() {
                0 => "No files chosen".to_owned(),
                1 => "1 file".to_owned(),
                n => format!("{n} files"),
            });
        });
        ui.horizontal(|ui| {
            if theme::secondary_button(ui, "Choose destination folder…").clicked() {
                if let Some(dir) = rfd::FileDialog::new().pick_folder() {
                    app.migrate.dest = Some(dir);
                }
            }
            match &app.migrate.dest {
                Some(d) => ui.weak(d.display().to_string()),
                None => ui.weak("No folder chosen"),
            };
        });
        ui.horizontal(|ui| {
            ui.label("Passphrase (optional)");
            ui.add(
                egui::TextEdit::singleline(&mut app.migrate.passphrase)
                    .password(true)
                    .hint_text("For any passphrase-encrypted files")
                    .desired_width(240.0),
            );
        });

        ui.add_space(theme::space::SM);
        let busy = app
            .migrate
            .job
            .as_ref()
            .is_some_and(tasks::Running::in_flight);
        let can = !busy
            && app.migrate.target_id.is_some()
            && !app.migrate.files.is_empty()
            && app.migrate.dest.is_some();
        if let Some(found) = &app.migrate.found {
            ui.weak(found);
        }
        ui.horizontal(|ui| {
            if theme::primary_button_enabled(ui, "Upgrade", can).clicked() {
                start_migration(app, ui.ctx().clone());
            }
            // After a run: the files that failed, ready for another try with
            // a different passphrase.
            let failed: Vec<std::path::PathBuf> = app
                .migrate
                .job
                .as_ref()
                .filter(|j| j.finished)
                .map(|j| j.failed.iter().map(|(p, _)| p.clone()).collect())
                .unwrap_or_default();
            if !failed.is_empty() && theme::secondary_button(ui, "Retry failed").clicked() {
                app.migrate.files = failed;
                app.migrate.found = None;
                app.migrate.job = None;
                start_migration(app, ui.ctx().clone());
            }
        });

        // Live results.
        if let Some(job) = &app.migrate.job {
            ui.add_space(theme::space::SM);
            ui.weak(format!(
                "{} of {} done{}",
                job.done.len() + job.failed.len(),
                job.total(),
                if job.in_flight() { "…" } else { "" }
            ));
            for outcome in &job.done {
                let name = outcome
                    .input
                    .file_name()
                    .map_or_else(String::new, |n| n.to_string_lossy().into_owned());
                ui.colored_label(theme::ACCENT, format!("✓ {name}"));
                if let Some(note) = &outcome.note {
                    ui.weak(note);
                }
            }
            for (input, why) in &job.failed {
                let name = input
                    .file_name()
                    .map_or_else(String::new, |n| n.to_string_lossy().into_owned());
                ui.colored_label(theme::danger_ink(ui), format!("⚠ {name} — {why}"));
            }
        }
    });
}

/// The panic wipe: one deliberate, confirmed action that deletes everything the
/// stores hold. The duress PIN (App lock) ends in the same wipe, silently.
fn panic_wipe_section(app: &mut App, ui: &mut egui::Ui) {
    const CONFIRM: &str = "DELETE";
    theme::card(ui, |ui| {
        theme::section(ui, "Panic wipe");
        ui.add_space(theme::space::SM);
        ui.colored_label(
            theme::danger_ink(ui),
            "Delete every identity, signing key, recipient, trusted signer and note, their \
             files on disk, and the app lock. This cannot be undone.",
        );
        ui.add_space(theme::space::SM);
        ui.horizontal(|ui| {
            ui.label(format!("Type {CONFIRM} to confirm:"));
            ui.add(
                egui::TextEdit::singleline(&mut app.wipe_confirm)
                    .hint_text(CONFIRM)
                    .desired_width(120.0),
            );
        });
        ui.add_space(theme::space::TIGHT);
        let armed = app.wipe_confirm == CONFIRM;
        if theme::primary_button_enabled(ui, "Wipe everything", armed).clicked() {
            run_panic_wipe(app);
        }
    });
}

fn run_panic_wipe(app: &mut App) {
    let trouble = app.wipe_everything();
    app.status = Some(match trouble {
        Some(why) => format!("Wipe finished with a problem: {why}"),
        None => "Everything has been wiped.".to_owned(),
    });
}

fn start_migration(app: &mut App, ctx: egui::Context) {
    let Some(target_id) = app.migrate.target_id.clone() else {
        return;
    };
    let Some(target_entry) = app.store.get(&target_id) else {
        return;
    };
    let target = target_entry.recipient.clone();
    let dest_dir = match app.migrate.dest.clone() {
        Some(d) => d,
        None => return,
    };
    // Every unprotected identity is a candidate decryptor for the old files.
    let identity_files: Vec<std::path::PathBuf> = app
        .store
        .entries()
        .iter()
        .filter(|e| !e.encrypted)
        .map(|e| app.store.path_for(e))
        .collect();
    let passphrase = (!app.migrate.passphrase.is_empty())
        .then(|| age::secrecy::SecretString::from(app.migrate.passphrase.clone()));
    let inputs = app.migrate.files.clone();

    let repaint = move || ctx.request_repaint();
    app.status = None;
    app.migrate.job = Some(tasks::spawn(
        tasks::Job::Migrate {
            inputs,
            target,
            identity_files,
            passphrase,
            dest_dir,
            root: app.migrate.root.clone(),
        },
        repaint,
    ));
}

/// Pick up every age file under `dir`, subfolders included, for the upgrade.
fn choose_migration_folder(app: &mut App, dir: std::path::PathBuf) {
    match agepony_core::folder::batch_files(&dir) {
        Ok((files, truncated)) => {
            let total = files.len();
            let age: Vec<std::path::PathBuf> = files
                .into_iter()
                .map(|(path, _)| path)
                .filter(|p| agepony_core::decrypt::looks_like_age_file(p))
                .collect();
            let other = total - age.len();
            let mut found = match age.len() {
                0 => "No age files in that folder.".to_owned(),
                1 => "1 age file found.".to_owned(),
                n => format!("{n} age files found."),
            };
            if other > 0 {
                found.push_str(&format!(" {other} other files are left alone."));
            }
            if truncated {
                found.push_str(&format!(
                    " The folder holds more than one run takes ({} files); run again on \
                     the subfolders that were not reached.",
                    agepony_core::folder::MAX_BATCH_FILES
                ));
            }
            app.migrate.files = age;
            app.migrate.root = Some(dir);
            app.migrate.found = Some(found);
        }
        Err(e) => app.status = Some(e.to_string()),
    }
}

/// One sibling app: name, what it does, where it runs, where it lives, and the
/// accent its own site uses.
struct PonyApp {
    name: &'static str,
    tagline: &'static str,
    platforms: &'static str,
    url: &'static str,
    accent: egui::Color32,
}

/// The rest of the family, ordered by how close each sits to what someone in a
/// file-encryption app is already doing — the same principle PGPony Desktop's
/// list uses. Names and platform strings are product names and OS names, left
/// exactly as they are everywhere else; the accents are each app's own, lifted
/// from the family band on agepony.com so the two lists agree.
const FAMILY: &[PonyApp] = &[
    PonyApp {
        name: "PGPony",
        tagline: "OpenPGP encryption for your messages and files.",
        platforms: "iPhone · Android · macOS · Windows · Linux",
        url: "https://pgpony.app",
        accent: egui::Color32::from_rgb(0x5F, 0xFF, 0xAF),
    },
    PonyApp {
        name: "PassPony",
        tagline: "Your pass and passage store, in your pocket.",
        platforms: "iPhone",
        url: "https://passpony.app",
        // Best-fit accent; swap for PassPony's own if the family band differs.
        accent: egui::Color32::from_rgb(0xE8, 0xC8, 0x4D),
    },
    PonyApp {
        name: "VaultPony",
        tagline: "VeraCrypt-compatible encrypted vaults, entirely on your device.",
        platforms: "Android",
        url: "https://vaultpony.app",
        // Best-fit accent; swap for VaultPony's own if the family band differs.
        accent: egui::Color32::from_rgb(0xD9, 0x53, 0x4F),
    },
    PonyApp {
        name: "QuorumPony",
        tagline: "Split a secret into cards. Any few rebuild it. One alone reveals nothing.",
        platforms: "iPhone",
        url: "https://quorumpony.com",
        accent: egui::Color32::from_rgb(0xC8, 0x97, 0x3A),
    },
    PonyApp {
        name: "ScrubPony",
        tagline: "Strips identifying metadata out of JPEGs without touching a pixel.",
        platforms: "Android · macOS · Linux",
        url: "https://scrubpony.app",
        accent: egui::Color32::from_rgb(0x9D, 0x7C, 0xF5),
    },
    PonyApp {
        name: "RelayPony",
        tagline: "Encrypted file transfer, phone to phone.",
        platforms: "iPhone · Android · macOS · Windows · Linux",
        url: "https://relaypony.app",
        accent: egui::Color32::from_rgb(0x1F, 0x9C, 0xF0),
    },
    PonyApp {
        name: "CarrierPony",
        tagline: "Private messaging and file transfer, sealed end to end.",
        platforms: "iPhone · Android",
        url: "https://carrierpony.com",
        accent: egui::Color32::from_rgb(0xF1, 0x66, 0x7B),
    },
    PonyApp {
        name: "BurnPony",
        tagline: "Send a secret. Encrypted on your phone, burned after reading.",
        platforms: "iPhone · Android",
        url: "https://burnpony.app",
        accent: egui::Color32::from_rgb(0xF6, 0x75, 0x29),
    },
];

/// One row of the family list: the app's accent as a dot, its name as the
/// link, where it runs, and one sentence on what it does.
fn family_row(ui: &mut egui::Ui, app_link: &PonyApp) {
    ui.horizontal(|ui| {
        let (dot, _) = ui.allocate_exact_size(egui::Vec2::splat(9.0), egui::Sense::hover());
        ui.painter()
            .circle_filled(dot.center(), 4.0, app_link.accent);
        ui.hyperlink_to(app_link.name, app_link.url);
        ui.label(
            egui::RichText::new(app_link.platforms)
                .font(egui::FontId::new(10.5, egui::FontFamily::Monospace))
                .color(ui.visuals().weak_text_color()),
        );
    });
    ui.horizontal(|ui| {
        ui.add_space(9.0 + theme::space::SM);
        ui.weak(app_link.tagline);
    });
    ui.add_space(theme::space::SM);
}

/// Settings > App lock (3.0.0, P10): set, change or remove the PIN or
/// password, the duress PIN, the idle timeout, and erase-after-failures.
fn app_lock_section(app: &mut App, ui: &mut egui::Ui) {
    use crate::app::LockForm;
    use agepony_core::lock::{ERASE_AFTER, SecretKind};
    theme::card(ui, |ui| {
        theme::section(ui, "App lock");
        ui.add_space(theme::space::SM);

        let Some(kind) = app.lock.kind() else {
            ui.weak(
                "Lock AgePony behind a PIN or password. It locks at launch, after a few minutes \
                 without use, and with Lock now. Note titles are sealed under it. It keeps \
                 people at this computer out of the app; your identities keep their own \
                 passphrases too.",
            );
            ui.add_space(theme::space::SM);
            ui.scope(|ui| {
                ui.set_max_width(240.0);
                if let Some(i) = theme::segmented(
                    ui,
                    &["PIN", "Password"],
                    usize::from(app.lock_ui.use_password),
                ) {
                    app.lock_ui.use_password = i == 1;
                }
            });
            let kind = if app.lock_ui.use_password {
                SecretKind::Password
            } else {
                SecretKind::Pin
            };
            new_pair(ui, &mut app.lock_ui, kind);
            let ready = !app.lock_ui.new1.is_empty() && *app.lock_ui.new1 == *app.lock_ui.new2;
            if theme::primary_button_enabled(ui, &format!("Set {}", kind.noun()), ready).clicked() {
                let secret = zeroize::Zeroizing::new(app.lock_ui.new1.to_string());
                // The notes key stays the same; it moves from notes/plain.key
                // into lock.json, wrapped, and only then is the plain copy
                // deleted. A failure in between leaves both, never neither.
                let result = agepony_core::notes::Notes::plain_key(&app.config_dir)
                    .and_then(|key| app.lock.set(kind, &secret, &key));
                match result {
                    Ok(()) => {
                        let forgot = agepony_core::notes::Notes::forget_plain_key(&app.config_dir);
                        app.status = Some(match forgot {
                            Ok(()) => format!(
                                "App lock set. AgePony now asks for your {} at launch.",
                                kind.noun()
                            ),
                            Err(e) => format!(
                                "App lock set, but notes/plain.key could not be deleted ({e}). \
                                 Delete it by hand to keep note titles sealed."
                            ),
                        });
                        app.lock_ui.clear();
                        app.forget_text_history();
                        app.mark_active();
                    }
                    Err(e) => app.status = Some(e.to_string()),
                }
            }
            return;
        };

        let noun = kind.noun();
        ui.horizontal(|ui| {
            ui.label(format!("Locked with a {noun}."));
            if theme::secondary_button(ui, "Lock now").clicked() {
                app.lock_now();
            }
        });
        ui.weak(format!("{}L locks it too.", crate::app::command_symbol()));
        ui.add_space(theme::space::SM);

        ui.horizontal(|ui| {
            ui.label("Lock after");
            let current = app.lock.idle_minutes();
            let mut chosen = current;
            egui::ComboBox::from_id_salt("idle-minutes")
                .selected_text(format!("{current} min without use"))
                .show_ui(ui, |ui| {
                    for m in [1, 5, 15, 30, 60] {
                        ui.selectable_value(&mut chosen, m, format!("{m} min"));
                    }
                });
            if chosen != current {
                if let Err(e) = app.lock.set_idle_minutes(chosen) {
                    app.status = Some(e.to_string());
                }
            }
        });
        ui.weak("Time away from the window counts as time without use.");
        ui.add_space(theme::space::SM);

        let mut erase = app.lock.erase_after_failures();
        if ui
            .checkbox(
                &mut erase,
                format!("Erase everything after {ERASE_AFTER} wrong attempts"),
            )
            .changed()
        {
            if let Err(e) = app.lock.set_erase_after_failures(erase) {
                app.status = Some(e.to_string());
            }
        }
        ui.weak(
            "After 5 wrong attempts every try waits: 30 seconds, doubling up to an hour, \
             even across restarts.",
        );
        ui.add_space(theme::space::SM);

        if app.lock.has_duress() {
            ui.colored_label(
                theme::PQ_BADGE,
                format!("A duress {noun} is set. Entering it at the lock screen wipes everything."),
            );
        }

        ui.horizontal_wrapped(|ui| {
            let mut open = |ui: &mut egui::Ui, label: &str, form: LockForm| {
                if theme::secondary_button(ui, label).clicked() {
                    app.lock_ui.clear();
                    app.lock_ui.use_password = kind == SecretKind::Password;
                    app.lock_ui.form = form;
                }
            };
            open(ui, &format!("Change {noun}…"), LockForm::Change);
            if app.lock.has_duress() {
                open(
                    ui,
                    &format!("Remove the duress {noun}…"),
                    LockForm::RemoveDuress,
                );
            } else {
                open(ui, &format!("Set a duress {noun}…"), LockForm::SetDuress);
            }
            open(ui, "Remove the lock…", LockForm::Remove);
        });

        let form = app.lock_ui.form;
        if form == LockForm::None {
            return;
        }
        ui.add_space(theme::space::SM);
        ui.separator();
        match form {
            LockForm::Change => {
                ui.strong(format!("Change your {noun}"));
                current_field(ui, &mut app.lock_ui, noun);
                if !app.lock.has_duress() {
                    ui.scope(|ui| {
                        ui.set_max_width(240.0);
                        if let Some(i) = theme::segmented(
                            ui,
                            &["PIN", "Password"],
                            usize::from(app.lock_ui.use_password),
                        ) {
                            app.lock_ui.use_password = i == 1;
                        }
                    });
                }
                let new_kind = if app.lock_ui.use_password {
                    SecretKind::Password
                } else {
                    SecretKind::Pin
                };
                new_pair(ui, &mut app.lock_ui, new_kind);
            }
            LockForm::SetDuress => {
                ui.strong(format!("Set a duress {noun}"));
                ui.weak(format!(
                    "Enter a second {noun}, different from your real one. Entering it at the lock \
                     screen wipes everything in AgePony silently and opens it as a fresh install. \
                     Choose something you can recall under pressure but would not use by habit. \
                     It can't be tested without wiping. Keys on a hardware key and backups kept \
                     elsewhere are not touched, and on an SSD or a copy-on-write disk (APFS, \
                     btrfs) deleted files may still be recoverable by someone with the disk; \
                     identities with a passphrase stay protected by it."
                ));
                current_field(ui, &mut app.lock_ui, noun);
                new_pair(ui, &mut app.lock_ui, kind);
            }
            LockForm::RemoveDuress => {
                ui.strong(format!("Remove the duress {noun}"));
                current_field(ui, &mut app.lock_ui, noun);
            }
            LockForm::Remove => {
                ui.strong("Remove the lock?");
                ui.weak(format!(
                    "AgePony will no longer ask for it, and your duress {noun} is removed too. \
                     Note titles go back to being stored readable."
                ));
                current_field(ui, &mut app.lock_ui, noun);
            }
            LockForm::None => {}
        }

        ui.horizontal(|ui| {
            let needs_pair = matches!(form, LockForm::Change | LockForm::SetDuress);
            let ready = !app.lock_ui.current.is_empty()
                && (!needs_pair
                    || (!app.lock_ui.new1.is_empty() && *app.lock_ui.new1 == *app.lock_ui.new2));
            if theme::primary_button_enabled(ui, "Confirm", ready).clicked() {
                apply_form(app, form, kind);
            }
            if theme::secondary_button(ui, "Cancel").clicked() {
                app.lock_ui.clear();
            }
        });
    });
}

fn current_field(ui: &mut egui::Ui, form: &mut crate::app::LockUi, noun: &str) {
    ui.add(
        egui::TextEdit::singleline(&mut *form.current)
            .password(true)
            .hint_text(format!("Current {noun}"))
            .desired_width(240.0),
    );
}

fn new_pair(
    ui: &mut egui::Ui,
    form: &mut crate::app::LockUi,
    kind: agepony_core::lock::SecretKind,
) {
    use agepony_core::lock::{MAX_PIN, MIN_PASSWORD, MIN_PIN, SecretKind};
    let hint = match kind {
        SecretKind::Pin => format!("New PIN, {MIN_PIN} to {MAX_PIN} digits"),
        SecretKind::Password => format!("New password, at least {MIN_PASSWORD} characters"),
    };
    ui.add(
        egui::TextEdit::singleline(&mut *form.new1)
            .password(true)
            .hint_text(hint)
            .desired_width(280.0),
    );
    ui.add(
        egui::TextEdit::singleline(&mut *form.new2)
            .password(true)
            .hint_text("Again")
            .desired_width(280.0),
    );
    if !form.new2.is_empty() && *form.new1 != *form.new2 {
        ui.colored_label(theme::danger_ink(ui), "They don't match.");
    } else if !form.new1.is_empty() {
        if let Err(e) = kind.validate(&form.new1) {
            ui.colored_label(theme::danger_ink(ui), e.to_string());
        }
    }
}

fn apply_form(app: &mut App, form: crate::app::LockForm, kind: agepony_core::lock::SecretKind) {
    use crate::app::LockForm;
    use agepony_core::lock::SecretKind;
    use agepony_core::notes::Notes;
    let now = agepony_core::clock::now_unix();
    let current = zeroize::Zeroizing::new(app.lock_ui.current.to_string());
    let new = zeroize::Zeroizing::new(app.lock_ui.new1.to_string());
    let result: agepony_core::Result<String> = match form {
        LockForm::Change => {
            let new_kind = if app.lock_ui.use_password {
                SecretKind::Password
            } else {
                SecretKind::Pin
            };
            app.lock
                .change(&current, new_kind, &new, now)
                .map(|()| format!("Your {} is changed.", new_kind.noun()))
        }
        LockForm::SetDuress => app
            .lock
            .set_duress(&current, &new, now)
            .map(|()| format!("Duress {} set.", kind.noun())),
        LockForm::RemoveDuress => app
            .lock
            .remove_duress(&current, now)
            .map(|()| format!("Duress {} removed.", kind.noun())),
        LockForm::Remove => {
            // The notes key is written back to notes/plain.key before
            // lock.json goes, so it is never in neither place.
            let config_dir = app.config_dir.clone();
            app.lock
                .begin_remove(&current, now)
                .and_then(|key| Notes::store_plain_key(&config_dir, &key))
                .and_then(|()| app.lock.finish_remove())
                .map(|()| "App lock removed.".to_owned())
        }
        LockForm::None => return,
    };
    // Wrong or right, the typed secrets are done with.
    app.forget_text_history();
    match result {
        Ok(msg) => {
            app.status = Some(msg);
            app.lock_ui.clear();
        }
        Err(e) => {
            app.status = Some(e.to_string());
            app.lock_ui.current = zeroize::Zeroizing::default();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_family_list_is_the_others_and_only_the_others() {
        // AgePony linking to itself would be silly, a duplicate URL means a
        // copy-paste slip, and every link must be https to a norsehorse site.
        let mut seen = std::collections::HashSet::new();
        for app_link in FAMILY {
            assert!(
                !app_link.url.contains("agepony.com"),
                "the family list must not contain this app itself"
            );
            assert!(
                app_link.url.starts_with("https://"),
                "{} is not https",
                app_link.name
            );
            assert!(seen.insert(app_link.url), "{} appears twice", app_link.name);
        }
        assert_eq!(FAMILY.len(), 8, "the family has eight other members");
    }
}
