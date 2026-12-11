//! Identities panel: the store, rendered.

use crate::app::App;
use crate::i18n::{t, tf};
use crate::theme;
use age::secrecy::SecretString;
use agepony_core::signing::store::SigningKind;
use agepony_core::store::Kind;

/// Draw the panel.
pub fn show_age(app: &mut App, ui: &mut egui::Ui) {
    theme::heading(ui, t("AGE identities"));
    ui.weak(tf("Stored in {0}", &[&app.config_dir.display()]));
    ui.add_space(8.0);

    let (named, ready) = name_fields(app, ui);
    ui.horizontal(|ui| {
        if theme::primary_button_enabled(ui, t("Generate classic"), ready).clicked() {
            generate(app, Kind::X25519);
        }
        if theme::primary_button_enabled(ui, t("Generate post-quantum"), ready).clicked() {
            generate(app, Kind::PostQuantum);
        }
        if theme::primary_button_enabled(ui, t("Import from file…"), named).clicked() {
            import(app);
        }
    });
    if !named {
        ui.weak(t("Give the identity a label first."));
    }
    ui.horizontal_wrapped(|ui| {
        ui.colored_label(theme::PQ_BADGE, "◆");
        ui.weak(t(
            "Post-quantum identities use the mlkem768x25519 recipient, the same one AgePony \
             on iOS and Android uses. A file encrypted to one cannot also carry a classic \
             recipient — the weakest recipient would set the bar.",
        ));
    });
    protect_and_import_hints(app, ui);

    ui.add_space(12.0);
    ui.separator();
    ui.add_space(8.0);

    if app.store.entries().is_empty() {
        theme::empty_state(
            ui,
            t("No identities yet. Generate one above, or import an existing identity file."),
        );
    } else {
        list(app, ui);
    }

    recently_deleted(app, ui);
    ui.add_space(12.0);
    ui.separator();
    ui.add_space(8.0);
    porting(app, ui);
}

pub fn show_ssh(app: &mut App, ui: &mut egui::Ui) {
    theme::heading(ui, t("SSH signing keys"));
    ui.weak(t("For signing on the SSHSIG screen. These cannot decrypt."));
    ui.add_space(8.0);

    let (named, ready) = name_fields(app, ui);
    ui.horizontal(|ui| {
        if theme::primary_button_enabled(ui, t("Generate SSH · Ed25519"), ready).clicked() {
            generate_ssh(app, SigningKind::Ed25519);
        }
        if theme::primary_button_enabled(ui, t("Generate SSH · RSA"), ready).clicked() {
            generate_ssh(app, SigningKind::Rsa);
        }
        if theme::primary_button_enabled(ui, t("Generate SSH · ML-DSA"), ready).clicked() {
            generate_ssh(app, SigningKind::MldsaEd25519);
        }
        if theme::primary_button_enabled(ui, t("Import SSH key…"), named).clicked() {
            import_ssh(app);
        }
    });
    if !named {
        ui.weak(t("Give the key a label first."));
    }
    protect_and_import_hints(app, ui);

    ui.add_space(12.0);
    ui.separator();
    ui.add_space(8.0);

    if app.signing_store.entries().is_empty() {
        theme::empty_state(ui, t("No signing keys yet. Generate or import one above."));
    } else {
        ssh_list(app, ui);
    }
}

/// Move an identity from a phone onto this machine.
///
/// The desktop's own identity is the channel: only the machine holding that
/// private key can read what the phone sends. No OTP, no server, no pairing.
fn porting(app: &mut App, ui: &mut egui::Ui) {
    theme::heading(ui, t("Port an identity from your phone"));
    ui.add_space(4.0);

    let Some(active) = app.store.active().cloned() else {
        ui.weak(t(
            "Generate or import an identity first — this machine needs one to receive with.",
        ));
        return;
    };

    ui.horizontal_wrapped(|ui| {
        ui.weak(t("Show this to your phone, encrypt the phone's identity to it, then bring the file back here."));
    });
    ui.add_space(4.0);

    ui.horizontal(|ui| {
        ui.label(t("Receiving as"));
        ui.strong(&active.label);
        if active.kind.is_post_quantum() {
            ui.colored_label(theme::PQ_BADGE, t("◆ quantum-safe transfer"));
        }
    });

    if !active.kind.is_post_quantum() {
        ui.horizontal_wrapped(|ui| {
            ui.colored_label(theme::DANGER, "⚠");
            ui.weak(t(
                "This transfer is only classically protected. Anyone who records the file \
                 today could read it with a quantum computer later — and it contains a \
                 private key. Set a post-quantum identity active before porting.",
            ));
        });
    }

    if theme::key_block(ui, Some(t("This machine's recipient")), &active.recipient) {
        app.status = Some(t("Recipient copied").to_owned());
    }

    ui.horizontal(|ui| {
        if theme::secondary_button(ui, t("Save to file…")).clicked() {
            save_recipient(app, &active.label, &active.recipient);
        }
        let label = if app.identities.show_qr {
            t("Hide QR code")
        } else {
            t("Show QR code")
        };
        if theme::secondary_button(ui, label).clicked() {
            app.identities.show_qr = !app.identities.show_qr;
        }
        if theme::primary_button(ui, t("Import ported file…")).clicked() {
            receive(app, &active.id);
        }
    });

    if app.identities.show_qr {
        qr_code(app, ui, &active.recipient);
    }

    pending(app, ui);
}

fn qr_code(app: &mut App, ui: &mut egui::Ui, recipient: &str) {
    // Rebuild only when the recipient changes.
    let stale = app
        .identities
        .qr
        .as_ref()
        .is_none_or(|(cached, _)| cached != recipient);
    if stale {
        app.identities.qr =
            crate::qr::render(ui.ctx(), "porting-qr", recipient).map(|r| (recipient.to_owned(), r));
    }

    let Some((_, rendered)) = app.identities.qr.as_ref() else {
        ui.colored_label(
            theme::DANGER,
            t("That recipient is too long to fit in a QR code."),
        );
        return;
    };

    ui.add_space(6.0);
    let size = rendered.preferred_size();
    ui.add(
        egui::Image::new(&rendered.texture)
            .fit_to_exact_size(egui::vec2(size, size))
            .texture_options(egui::TextureOptions::NEAREST),
    );
    ui.weak(tf(
        "{0} modules square · {1} characters encoded",
        &[&rendered.modules, &rendered.encoded.len()],
    ));

    if rendered.is_dense() {
        ui.horizontal_wrapped(|ui| {
            ui.weak(t(
                "That is a dense code — a post-quantum public key is 1216 bytes. Hold the \
                 phone steady and close, or use Save to file and send it across another way.",
            ));
        });
    }
}

fn save_recipient(app: &mut App, label: &str, recipient: &str) {
    let Some(path) = rfd::FileDialog::new()
        .set_file_name(format!("{label}-recipient.txt"))
        .save_file()
    else {
        return;
    };
    let body = format!("# {} — {}\n{}\n", "AgePony Desktop", label, recipient);
    app.status = Some(match std::fs::write(&path, body) {
        Ok(()) => tf("Wrote {0}", &[&path.display()]),
        Err(e) => e.to_string(),
    });
}

fn receive(app: &mut App, active_id: &str) {
    let Some(path) = rfd::FileDialog::new()
        .add_filter(t("age files"), &["age", "txt"])
        .pick_file()
    else {
        return;
    };

    // The active identity may itself be passphrase protected; reuse the field
    // already on this panel rather than inventing a second prompt.
    let passphrase = (!app.identities.passphrase.is_empty())
        .then(|| SecretString::from(app.identities.passphrase.clone()));

    let identities = match app.store.load(active_id, passphrase.as_ref()) {
        Ok(k) => k,
        Err(e) => {
            app.status = Some(tf(
                "Could not unlock the receiving identity: {0}. Tick “Protect with a passphrase” above and enter it, then try again.",
                &[&crate::i18n::err(&e)],
            ));
            return;
        }
    };

    match agepony_core::porting::open(&path, &identities) {
        Ok(ported) => {
            if let Some(existing) = app.store.find_by_recipient(&ported.recipient) {
                app.status = Some(tf(
                    "That identity is already here, stored as “{0}”.",
                    &[&existing.label],
                ));
                return;
            }
            let label = ported
                .suggested_label
                .clone()
                .unwrap_or_else(|| t("Ported identity").to_owned());
            app.status = None;
            app.identities.pending_port = Some(crate::app::PendingPort { ported, label });
        }
        Err(e) => {
            app.status = Some(tf(
                "Could not open that file: {0}. Check the phone encrypted it to the recipient shown above.",
                &[&crate::i18n::err(&e)],
            ));
        }
    }
}

fn pending(app: &mut App, ui: &mut egui::Ui) {
    if app.identities.pending_port.is_none() {
        return;
    }

    let mut install = false;
    let mut cancel = false;

    if let Some(port) = app.identities.pending_port.as_mut() {
        ui.add_space(8.0);
        theme::card(ui, |ui| {
            ui.strong(t("An identity arrived"));
            ui.horizontal(|ui| {
                ui.weak(crate::app::kind_label(port.ported.kind));
                if port.ported.kind.is_post_quantum() {
                    theme::pq_badge(ui);
                }
            });
            theme::key_block(ui, Some(t("Recipient")), &port.ported.recipient);
            ui.horizontal(|ui| {
                ui.label(t("Store it as"));
                ui.add(egui::TextEdit::singleline(&mut port.label).desired_width(220.0));
            });
            ui.horizontal(|ui| {
                install =
                    theme::primary_button_enabled(ui, t("Install"), !port.label.trim().is_empty())
                        .clicked();
                cancel = theme::destructive_button(ui, t("Discard")).clicked();
            });
            ui.weak(t(
                "Delete the transfer file once this is installed — it holds a private key, \
                 readable by this machine.",
            ));
        });
    }

    if install {
        if let Some(port) = app.identities.pending_port.take() {
            let protect = app
                .identities
                .protect
                .then(|| SecretString::from(app.identities.passphrase.clone()));
            let result = agepony_core::vault::install_ported(
                &mut app.store,
                &mut app.book,
                &port.ported,
                &port.label,
                protect.as_ref(),
            )
            .map(|e| tf("Installed {0}", &[&e.label]));
            app.save_book();
            app.report(result);
        }
    } else if cancel {
        // Dropping it zeroizes the key material it was holding.
        app.identities.pending_port = None;
        app.status = Some(t("Discarded").to_owned());
    }
}

fn name_fields(app: &mut App, ui: &mut egui::Ui) -> (bool, bool) {
    ui.horizontal(|ui| {
        ui.label(t("Label"));
        ui.add(
            egui::TextEdit::singleline(&mut app.identities.label)
                .hint_text(t("Laptop"))
                .desired_width(200.0),
        );
    });

    ui.horizontal(|ui| {
        ui.checkbox(&mut app.identities.protect, t("Protect with a passphrase"));
        if app.identities.protect {
            ui.add(
                egui::TextEdit::singleline(&mut app.identities.passphrase)
                    .password(true)
                    .hint_text(t("Passphrase"))
                    .desired_width(220.0),
            );
        }
    });

    let named = !app.identities.label.trim().is_empty();
    let ready = named && (!app.identities.protect || !app.identities.passphrase.is_empty());
    (named, ready)
}

fn protect_and_import_hints(app: &mut App, ui: &mut egui::Ui) {
    if app.identities.protect {
        ui.horizontal_wrapped(|ui| {
            ui.weak(t(
                "A protected identity file is an ordinary age file, so `age -d` and the \
                 mobile apps can open it. There is no recovery if you forget the passphrase.",
            ));
        });
    }

    if !app.identities.import_passphrase.is_empty() {
        ui.horizontal(|ui| {
            ui.label(t("Passphrase for the file being imported"));
            ui.add(
                egui::TextEdit::singleline(&mut app.identities.import_passphrase)
                    .password(true)
                    .desired_width(220.0),
            );
        });
    }
}

fn list(app: &mut App, ui: &mut egui::Ui) {
    // Collect first: the loop mutates the store, and holding a borrow across
    // that is exactly the thing the borrow checker exists to stop.
    let all: Vec<_> = app.store.entries().to_vec();
    let active = app.store.active_id().map(str::to_owned);
    let needle = search_field(ui, &mut app.identities.search, all.len());
    let entries = all.into_iter().filter(|e| {
        needle.is_empty()
            || e.label.to_lowercase().contains(&needle)
            || e.recipient.to_lowercase().contains(&needle)
    });

    for entry in entries {
        let is_active = active.as_deref() == Some(entry.id.as_str());

        theme::card(ui, |ui| {
            ui.horizontal(|ui| {
                theme::avatar(ui, &entry.recipient, &entry.label);
                ui.strong(&entry.label);
                if entry.kind.is_post_quantum() {
                    theme::pq_badge(ui);
                }
                if entry.encrypted {
                    theme::passphrase_badge(ui);
                }
                if is_active {
                    ui.colored_label(theme::ACCENT, t("active"));
                }
            });

            ui.weak(tf(
                "{0} · created {1}",
                &[&crate::app::kind_label(entry.kind), &entry.created],
            ));

            if theme::key_block(ui, Some(t("Recipient")), &entry.recipient) {
                app.status = Some(tf("Copied the recipient for {0}", &[&entry.label]));
            }

            ui.horizontal(|ui| {
                if !is_active && theme::secondary_button(ui, t("Set active")).clicked() {
                    let result = app
                        .store
                        .set_active(&entry.id)
                        .map(|()| tf("{0} is now the active identity", &[&entry.label]));
                    app.report(result);
                }
                if theme::secondary_button(ui, t("Rename")).clicked() {
                    app.identities.renaming = Some((entry.id.clone(), entry.label.clone()));
                }
                if theme::secondary_button(ui, t("Export…")).clicked() {
                    export(app, &entry.id, &entry.label, entry.encrypted);
                }
                if theme::destructive_button(ui, t("Delete…")).clicked() {
                    app.identities.deleting = Some((entry.id.clone(), String::new()));
                }
            });

            rename_row(app, ui, &entry.id);
            delete_row(app, ui, &entry.id, &entry.label);
        });
        ui.add_space(4.0);
    }
}

fn rename_row(app: &mut App, ui: &mut egui::Ui, id: &str) {
    let Some((renaming_id, _)) = app.identities.renaming.as_ref() else {
        return;
    };
    if renaming_id != id {
        return;
    }

    let mut commit = false;
    let mut cancel = false;
    if let Some((_, text)) = app.identities.renaming.as_mut() {
        ui.horizontal(|ui| {
            ui.label(t("New label"));
            ui.add(egui::TextEdit::singleline(text).desired_width(200.0));
            commit = theme::primary_button(ui, t("Save")).clicked();
            cancel = theme::secondary_button(ui, t("Cancel")).clicked();
        });
    }

    if commit {
        if let Some((id, text)) = app.identities.renaming.take() {
            let result = app
                .store
                .rename(&id, &text)
                .map(|()| tf("Renamed to {0}", &[&text]));
            app.report(result);
        }
    } else if cancel {
        app.identities.renaming = None;
    }
}

/// The identity recycle bin, shown as a collapsing section below the list.
fn recently_deleted(app: &mut App, ui: &mut egui::Ui) {
    let trashed: Vec<_> = app.store.trashed().to_vec();
    if trashed.is_empty() {
        return;
    }
    ui.add_space(12.0);
    egui::CollapsingHeader::new(tf("Recently deleted ({0})", &[&trashed.len()])).show(ui, |ui| {
        ui.weak(
            t("Restoring an identity brings its private key back. Removed for good, it and anything encrypted only to it cannot be recovered."),
        );
        ui.add_space(4.0);
        for item in trashed {
            theme::card(ui, |ui| {
                ui.horizontal(|ui| {
                    theme::avatar(ui, &item.entry.recipient, &item.entry.label);
                    ui.strong(&item.entry.label);
                    if item.entry.kind.is_post_quantum() {
                        theme::pq_badge(ui);
                    }
                });
                ui.weak(tf("deleted {0}", &[&item.deleted_at]));
                ui.horizontal(|ui| {
                    if theme::secondary_button(ui, t("Restore")).clicked() {
                        let r = agepony_core::vault::restore(
                            &mut app.store,
                            &mut app.book,
                            &item.entry.id,
                        )
                        .map(|()| tf("Restored {0}", &[&item.entry.label]));
                        app.save_book();
                        app.report(r);
                    }
                    if theme::destructive_button(ui, t("Delete forever")).clicked() {
                        match app.store.purge(&item.entry.id) {
                            Ok(()) => {
                                app.status = Some(tf("Removed {0} for good", &[&item.entry.label]));
                            }
                            Err(e) => {
                                app.status =
                                    Some(tf(
                                    "Could not remove {0}: {1}",
                                    &[&item.entry.label, &crate::i18n::err(&e)],
                                ));
                            }
                        }
                    }
                });
            });
            ui.add_space(4.0);
        }
        if theme::secondary_button(ui, t("Empty recycle bin")).clicked() {
            match app.store.empty_trash() {
                Ok(()) => app.status = Some(t("Emptied the recycle bin").to_string()),
                Err(e) => app.status = Some(tf("Could not empty the recycle bin: {0}", &[&crate::i18n::err(&e)])),
            }
        }
    });
}

fn delete_row(app: &mut App, ui: &mut egui::Ui, id: &str, label: &str) {
    let Some((deleting_id, _)) = app.identities.deleting.as_ref() else {
        return;
    };
    if deleting_id != id {
        return;
    }

    let mut confirmed = false;
    let mut cancel = false;
    if let Some((_, typed)) = app.identities.deleting.as_mut() {
        ui.colored_label(
            theme::DANGER,
            tf(
                "Deleting moves {0} to Recently deleted, where you can restore it for 30 days. After that, or if you remove it for good, anything encrypted only to it becomes unreadable. Its recipient is dropped from your book until you restore it.",
                &[&label],
            ),
        );
        ui.horizontal(|ui| {
            ui.label(tf("Type “{0}” to confirm", &[&label]));
            ui.add(egui::TextEdit::singleline(typed).desired_width(200.0));
            confirmed =
                typed.trim() == label && theme::destructive_button(ui, t("Delete")).clicked();
            cancel = theme::secondary_button(ui, t("Cancel")).clicked();
        });
    }

    if confirmed {
        if let Some((id, _)) = app.identities.deleting.take() {
            let result = agepony_core::vault::soft_delete(&mut app.store, &mut app.book, &id)
                .map(|()| tf("Moved {0} to Recently deleted", &[&label]));
            app.save_book();
            app.report(result);
        }
    } else if cancel {
        app.identities.deleting = None;
    }
}

/// A search box over a list of keys, once the list is long enough to want
/// one. Returns what to match, lower-cased; empty matches everything.
fn search_field(ui: &mut egui::Ui, text: &mut String, count: usize) -> String {
    const WORTH_SEARCHING: usize = 6;
    if count < WORTH_SEARCHING {
        // A filter left over from a longer list must not hide what is left.
        text.clear();
        return String::new();
    }
    ui.horizontal(|ui| {
        ui.label(t("Search"));
        ui.add(egui::TextEdit::singleline(text).desired_width(240.0));
    });
    ui.add_space(theme::space::SM);
    text.trim().to_lowercase()
}

/// The SSH signing keys, listed below the age identities.
fn ssh_list(app: &mut App, ui: &mut egui::Ui) {
    let all = app.signing_store.entries().to_vec();
    if all.is_empty() {
        return;
    }
    let needle = search_field(ui, &mut app.identities.ssh_search, all.len());
    let entries = all.into_iter().filter(|e| {
        needle.is_empty()
            || e.label.to_lowercase().contains(&needle)
            || e.public_line.to_lowercase().contains(&needle)
            || e.fingerprint.to_lowercase().contains(&needle)
    });

    for entry in entries {
        theme::card(ui, |ui| {
            ui.horizontal(|ui| {
                ui.strong(&entry.label);
                theme::capsule(ui, entry.kind.label(), theme::ACCENT);
                if entry.encrypted {
                    theme::passphrase_badge(ui);
                }
            });
            ui.weak(tf("created {0}", &[&entry.created]));
            ui.add(
                egui::Label::new(
                    egui::RichText::new(&entry.fingerprint)
                        .monospace()
                        .size(11.0),
                )
                .wrap(),
            );
            ui.add(
                egui::Label::new(
                    egui::RichText::new(&entry.public_line)
                        .monospace()
                        .size(11.0),
                )
                .wrap(),
            );
            ui.horizontal(|ui| {
                if theme::secondary_button(ui, t("Copy public key")).clicked() {
                    ui.ctx().copy_text(entry.public_line.clone());
                    app.status = Some(t("Public key copied.").to_owned());
                }
                if theme::secondary_button(ui, t("Export…")).clicked() {
                    export_ssh_public(app, &entry.label, &entry.public_line);
                }
                if theme::secondary_button(ui, t("Rename")).clicked() {
                    app.identities.ssh_renaming = Some((entry.id.clone(), entry.label.clone()));
                }
                if theme::destructive_button(ui, t("Delete…")).clicked() {
                    app.identities.ssh_deleting = Some((entry.id.clone(), String::new()));
                }
            });
            ssh_rename_row(app, ui, &entry.id);
            ssh_delete_row(app, ui, &entry.id, &entry.label);
        });
        ui.add_space(4.0);
    }
}

/// Write an SSH signing key's public line to a `.pub` file the user chooses,
/// so they can hand it out for others to verify against (issue #5).
fn export_ssh_public(app: &mut App, label: &str, public_line: &str) {
    let suggested = format!("{}.pub", label.replace(' ', "_"));
    let Some(dest) = rfd::FileDialog::new().set_file_name(&suggested).save_file() else {
        return;
    };
    let body = if public_line.ends_with('\n') {
        public_line.to_owned()
    } else {
        format!("{public_line}\n")
    };
    match std::fs::write(&dest, body) {
        Ok(()) => app.status = Some(tf("Exported {0}'s public key", &[&label])),
        Err(e) => app.status = Some(tf("Could not export the public key: {0}", &[&e])),
    }
}

fn ssh_rename_row(app: &mut App, ui: &mut egui::Ui, id: &str) {
    let Some((renaming_id, _)) = app.identities.ssh_renaming.as_ref() else {
        return;
    };
    if renaming_id != id {
        return;
    }
    let mut commit = false;
    let mut cancel = false;
    if let Some((_, text)) = app.identities.ssh_renaming.as_mut() {
        ui.horizontal(|ui| {
            ui.label(t("New label"));
            ui.add(egui::TextEdit::singleline(text).desired_width(200.0));
            commit = theme::primary_button(ui, t("Save")).clicked();
            cancel = theme::secondary_button(ui, t("Cancel")).clicked();
        });
    }
    if commit {
        if let Some((id, text)) = app.identities.ssh_renaming.take() {
            let result = app
                .signing_store
                .rename(&id, &text)
                .map(|()| tf("Renamed to {0}", &[&text]));
            app.report(result);
        }
    } else if cancel {
        app.identities.ssh_renaming = None;
    }
}

fn ssh_delete_row(app: &mut App, ui: &mut egui::Ui, id: &str, label: &str) {
    let Some((deleting_id, _)) = app.identities.ssh_deleting.as_ref() else {
        return;
    };
    if deleting_id != id {
        return;
    }
    let mut confirmed = false;
    let mut cancel = false;
    if let Some((_, typed)) = app.identities.ssh_deleting.as_mut() {
        ui.colored_label(
            theme::DANGER,
            tf(
                "Deleting {0} removes its private key. You will not be able to sign with it again.",
                &[&label],
            ),
        );
        ui.horizontal(|ui| {
            ui.label(tf("Type “{0}” to confirm", &[&label]));
            ui.add(egui::TextEdit::singleline(typed).desired_width(200.0));
            confirmed =
                typed.trim() == label && theme::destructive_button(ui, t("Delete")).clicked();
            cancel = theme::secondary_button(ui, t("Cancel")).clicked();
        });
    }
    if confirmed {
        if let Some((id, _)) = app.identities.ssh_deleting.take() {
            let result = app
                .signing_store
                .delete(&id)
                .map(|()| tf("Deleted {0}", &[&label]));
            app.report(result);
        }
    } else if cancel {
        app.identities.ssh_deleting = None;
    }
}

fn generate_ssh(app: &mut App, kind: SigningKind) {
    let label = app.identities.label.trim().to_owned();
    let passphrase = app
        .identities
        .protect
        .then(|| SecretString::from(app.identities.passphrase.clone()));

    // RSA generation takes a moment; ed25519 is instant.
    let result = app
        .signing_store
        .generate(&label, kind, passphrase.as_ref())
        .map(|e| tf("Generated {0} ({1})", &[&e.label, &e.kind.label()]));

    if result.is_ok() {
        app.identities.label.clear();
        app.identities.passphrase.clear();
        app.identities.protect = false;
    }
    app.report(result);
}

fn import_ssh(app: &mut App) {
    let Some(source) = rfd::FileDialog::new().pick_file() else {
        return;
    };
    let text = match std::fs::read_to_string(&source) {
        Ok(t) => t,
        Err(e) => {
            app.status = Some(tf("Couldn't read the key file: {0}", &[&e]));
            return;
        }
    };

    let label = app.identities.label.trim().to_owned();
    let source_pass = (!app.identities.import_passphrase.trim().is_empty())
        .then(|| SecretString::from(app.identities.import_passphrase.trim().to_owned()));
    let protect = app
        .identities
        .protect
        .then(|| SecretString::from(app.identities.passphrase.clone()));

    match app
        .signing_store
        .import(&label, &text, source_pass.as_ref(), protect.as_ref())
    {
        Ok(e) => {
            app.identities.label.clear();
            app.identities.passphrase.clear();
            app.identities.import_passphrase.clear();
            app.identities.protect = false;
            app.status = Some(tf("Imported {0} ({1})", &[&e.label, &e.kind.label()]));
        }
        Err(agepony_core::CoreError::PassphraseRequired) => {
            // Surface the passphrase field (protect_and_import_hints shows it when non-empty).
            if app.identities.import_passphrase.is_empty() {
                app.identities.import_passphrase = " ".to_owned();
            }
            app.status = Some(
                t("That key is passphrase protected. Enter its passphrase, then import again.")
                    .to_owned(),
            );
        }
        Err(e) => app.status = Some(crate::i18n::err(&e)),
    }
}

fn generate(app: &mut App, kind: Kind) {
    let label = app.identities.label.trim().to_owned();
    let passphrase = app
        .identities
        .protect
        .then(|| SecretString::from(app.identities.passphrase.clone()));

    let result = agepony_core::vault::generate(
        &mut app.store,
        &mut app.book,
        &label,
        kind,
        passphrase.as_ref(),
    )
    .map(|e| {
        tf(
            "Created {0} ({1}) — its recipient is in your book, so you can encrypt to yourself",
            &[&e.label, &crate::app::kind_label(e.kind)],
        )
    });
    app.save_book();

    if result.is_ok() {
        app.identities.label.clear();
        app.identities.passphrase.clear();
        app.identities.protect = false;
    }
    app.report(result);
}

fn import(app: &mut App) {
    let Some(source) = rfd::FileDialog::new().pick_file() else {
        return;
    };

    // Peek first so the passphrase field only appears when it is actually
    // needed, rather than asking everyone for a passphrase just in case.
    let needs_passphrase = std::fs::read(&source)
        .map(|b| agepony_core::identity::looks_encrypted(&b))
        .unwrap_or(false);

    if needs_passphrase && app.identities.import_passphrase.is_empty() {
        app.identities.import_passphrase = " ".to_owned();
        app.status = Some(
            t("That identity file is passphrase protected. Enter its passphrase, then import again.")
                .to_owned(),
        );
        return;
    }

    let source_passphrase = needs_passphrase
        .then(|| SecretString::from(app.identities.import_passphrase.trim().to_owned()));
    let passphrase = app
        .identities
        .protect
        .then(|| SecretString::from(app.identities.passphrase.clone()));

    let label = app.identities.label.trim().to_owned();
    let result = app
        .store
        .import(
            &label,
            &source,
            source_passphrase.as_ref(),
            passphrase.as_ref(),
        )
        .map(|e| {
            tf(
                "Imported {0} ({1})",
                &[&e.label, &crate::app::kind_label(e.kind)],
            )
        });

    if result.is_ok() {
        app.identities.label.clear();
        app.identities.passphrase.clear();
        app.identities.import_passphrase.clear();
        app.identities.protect = false;
    }
    app.report(result);
}

fn export(app: &mut App, id: &str, label: &str, encrypted: bool) {
    let suggested = if encrypted {
        format!("{label}.age")
    } else {
        format!("{label}.txt")
    };
    let Some(destination) = rfd::FileDialog::new().set_file_name(&suggested).save_file() else {
        return;
    };

    let result = app.store.export(id, &destination).map(|()| {
        if encrypted {
            tf("Exported {0}, still passphrase protected", &[&label])
        } else {
            tf(
                "Exported {0} — this file contains an unprotected secret key",
                &[&label],
            )
        }
    });
    app.report(result);
}
