//! Recipient book panel.
//!
//! Public key material only. Nothing written here is secret, which is why the
//! file can be exported, synced or emailed without a second thought.

use crate::app::App;
use crate::i18n::{t, tf};
use crate::theme;

/// Draw the panel.
pub fn show(app: &mut App, ui: &mut egui::Ui) {
    theme::heading(ui, t("Recipients"));
    ui.weak(tf("Stored in {0}", &[&app.book_path.display()]));
    ui.add_space(8.0);

    toolbar(app, ui);

    if app.recipients.form_open {
        ui.add_space(8.0);
        form(app, ui);
    }

    ui.add_space(8.0);
    ui.separator();
    ui.add_space(8.0);

    if app.book.entries.is_empty() {
        theme::empty_state(
            ui,
            t("No recipients yet. Add one above, or import an age recipients file."),
        );
    } else {
        table(app, ui);
    }

    recently_deleted(app, ui);
}

/// The recipient recycle bin, shown as a collapsing section below the list.
fn recently_deleted(app: &mut App, ui: &mut egui::Ui) {
    let trashed: Vec<_> = app.book.trashed().to_vec();
    if trashed.is_empty() {
        return;
    }
    ui.add_space(8.0);
    egui::CollapsingHeader::new(tf("Recently deleted ({0})", &[&trashed.len()])).show(ui, |ui| {
        ui.weak(t(
            "Removed recipients wait here for 30 days. Restore one, or remove it for good.",
        ));
        ui.add_space(4.0);
        for item in trashed {
            theme::card(ui, |ui| {
                ui.horizontal(|ui| {
                    theme::avatar(ui, &item.entry.recipient, &item.entry.name);
                    ui.strong(&item.entry.name);
                });
                ui.weak(tf("removed {0}", &[&item.deleted_at]));
                ui.horizontal(|ui| {
                    if theme::secondary_button(ui, t("Restore")).clicked() {
                        app.book.restore(&item.entry.name);
                        app.save_book();
                        app.status = Some(tf("Restored {0}", &[&item.entry.name]));
                    }
                    if theme::destructive_button(ui, t("Delete forever")).clicked() {
                        app.book.purge(&item.entry.name);
                        app.save_book();
                        app.status = Some(tf("Removed {0} for good", &[&item.entry.name]));
                    }
                });
            });
            ui.add_space(4.0);
        }
        if theme::secondary_button(ui, t("Empty recycle bin")).clicked() {
            app.book.empty_trash();
            app.save_book();
            app.status = Some(t("Emptied the recycle bin").to_string());
        }
    });
}

fn toolbar(app: &mut App, ui: &mut egui::Ui) {
    ui.horizontal(|ui| {
        ui.label(t("Search"));
        ui.add(
            egui::TextEdit::singleline(&mut app.recipients.search)
                .hint_text(t("name, recipient or note"))
                .desired_width(240.0),
        );
        if theme::primary_button(ui, t("Add…")).clicked() {
            app.recipients.editing = None;
            app.recipients.name.clear();
            app.recipients.recipient.clear();
            app.recipients.note.clear();
            app.recipients.form_open = true;
        }
        if theme::secondary_button(ui, t("Import…")).clicked() {
            import(app);
        }
        if theme::secondary_button(ui, t("Export…")).clicked() {
            export(app);
        }
    });
}

fn form(app: &mut App, ui: &mut egui::Ui) {
    let editing = app.recipients.editing.clone();

    theme::card(ui, |ui| {
        ui.strong(match editing.as_deref() {
            Some(name) => tf("Editing {0}", &[&name]),
            None => t("New recipient").to_owned(),
        });

        egui::Grid::new("recipient-form")
            .num_columns(2)
            .spacing([8.0, 6.0])
            .show(ui, |ui| {
                ui.label(t("Name"));
                ui.add(
                    egui::TextEdit::singleline(&mut app.recipients.name)
                        .hint_text(t("Ada's laptop"))
                        .desired_width(320.0),
                );
                ui.end_row();

                ui.label(t("Recipient"));
                ui.add(
                    egui::TextEdit::multiline(&mut app.recipients.recipient)
                        .hint_text(t("age1… or age1pq… or ssh-ed25519 …"))
                        .desired_rows(2)
                        .desired_width(420.0),
                );
                ui.end_row();

                ui.label(t("Note"));
                ui.add(
                    egui::TextEdit::singleline(&mut app.recipients.note)
                        .hint_text(t("optional"))
                        .desired_width(320.0),
                );
                ui.end_row();
            });

        // Validate as the user types, so a bad paste is obvious before saving
        // rather than at encrypt time.
        let typed = app.recipients.recipient.trim();
        if !typed.is_empty() {
            match agepony_core::recipient::parse(typed) {
                Ok(parsed) => {
                    if parsed.kind.is_post_quantum() {
                        ui.colored_label(theme::PQ_BADGE, t("◆ post-quantum recipient"));
                    } else {
                        ui.weak(t("valid recipient"));
                    }
                }
                Err(e) => {
                    ui.colored_label(theme::DANGER, crate::i18n::err(&e));
                }
            }
        }

        ui.horizontal(|ui| {
            if theme::primary_button(ui, t("Save")).clicked() {
                save(app);
            }
            if theme::secondary_button(ui, t("Cancel")).clicked() {
                app.recipients.form_open = false;
                app.recipients.editing = None;
            }
        });
    });
}

fn table(app: &mut App, ui: &mut egui::Ui) {
    let matches: Vec<_> = app
        .book
        .search(&app.recipients.search)
        .into_iter()
        .cloned()
        .collect();

    ui.weak(tf(
        "{0} of {1} shown",
        &[&matches.len(), &app.book.entries.len()],
    ));
    ui.add_space(4.0);

    for entry in matches {
        let kind = agepony_core::recipient::parse(&entry.recipient)
            .ok()
            .map(|p| p.kind);

        theme::card(ui, |ui| {
            ui.horizontal(|ui| {
                theme::avatar(ui, &entry.recipient, &entry.name);
                ui.strong(&entry.name);
                if entry.is_own() {
                    theme::capsule(ui, t("Yours"), theme::ACCENT);
                }
                match kind {
                    Some(k) if k.is_post_quantum() => {
                        theme::pq_badge(ui);
                    }
                    Some(_) => {}
                    None => {
                        ui.colored_label(theme::DANGER, t("unrecognised recipient"));
                    }
                }
            });

            if let Some(note) = entry.note.as_deref().filter(|n| !n.trim().is_empty()) {
                ui.weak(note);
            }
            if theme::key_block(ui, None, &entry.recipient) {
                app.status = Some(tf("Copied {0}", &[&entry.name]));
            }

            ui.horizontal(|ui| {
                if theme::secondary_button(ui, t("Edit")).clicked() {
                    app.recipients.editing = Some(entry.name.clone());
                    app.recipients.name = entry.name.clone();
                    app.recipients.recipient = entry.recipient.clone();
                    app.recipients.note = entry.note.clone().unwrap_or_default();
                    app.recipients.form_open = true;
                }
                if entry.is_own() {
                    // Removing this would only make it come back on the next
                    // launch, since it belongs to an identity that still
                    // exists. Deleting the identity is the real action, and it
                    // takes the recipient with it.
                    ui.add_enabled(false, egui::Button::new(t("Remove")))
                        .on_disabled_hover_text(
                            t("This is your own key. Delete the identity on the Identities tab to remove it."),
                        );
                } else if theme::destructive_button(ui, t("Remove")).clicked() {
                    // Soft-remove: it moves to Recently deleted, restorable for
                    // 30 days. A public key can be pasted back in a second, but
                    // a saved name and note are worth not losing to a misclick.
                    app.book.soft_remove(&entry.name);
                    app.save_book();
                    app.status = Some(tf("Moved {0} to Recently deleted", &[&entry.name]));
                }
            });
        });
        ui.add_space(4.0);
    }
}

fn save(app: &mut App) {
    let name = app.recipients.name.clone();
    let recipient = app.recipients.recipient.clone();
    let note = Some(app.recipients.note.clone()).filter(|n| !n.trim().is_empty());

    let result = match app.recipients.editing.clone() {
        Some(current) => app
            .book
            .update(&current, &name, &recipient, note)
            .map(|()| tf("Updated {0}", &[&name])),
        None => app
            .book
            .add(&name, &recipient, note)
            .map(|()| tf("Added {0}", &[&name])),
    };

    if result.is_ok() {
        app.recipients.form_open = false;
        app.recipients.editing = None;
        app.save_book();
    }
    app.report(result);
}

fn import(app: &mut App) {
    let Some(path) = rfd::FileDialog::new().pick_file() else {
        return;
    };
    let result = app
        .book
        .import_recipients_file(&path)
        .map(|n| tf("Imported {0} recipient(s)", &[&n]));
    if result.is_ok() {
        app.save_book();
    }
    app.report(result);
}

fn export(app: &mut App) {
    let Some(path) = rfd::FileDialog::new()
        .set_file_name("agepony-recipients.txt")
        .save_file()
    else {
        return;
    };
    let result = app
        .book
        .export_recipients_file(&path)
        .map(|()| tf("Exported to {0}", &[&path.display()]));
    app.report(result);
}
