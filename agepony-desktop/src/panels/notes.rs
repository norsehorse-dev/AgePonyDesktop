//! The Notes screen (3.0.0, P15): Android's notes for Desktop. Each body is
//! encrypted with its own passphrase; titles are sealed under the app lock.

use crate::app::{App, NoteView};
use crate::i18n::{t, tf};
use crate::theme;
use age::secrecy::SecretString;

/// Draw the screen.
pub fn show(app: &mut App, ui: &mut egui::Ui) {
    let mut want_new = false;
    theme::screen_head(
        ui,
        t("Notes"),
        t("Short notes, each locked with its own passphrase."),
        |ui| {
            if matches!(app.notes_ui.view, NoteView::List)
                && app.notes.is_some()
                && theme::primary_button(ui, t("New note")).clicked()
            {
                want_new = true;
            }
        },
    );
    if want_new {
        app.notes_ui.clear_secrets();
        app.forget_text_history();
        app.notes_ui.view = NoteView::New;
    }

    if let Some(why) = &app.notes_error {
        theme::card(ui, |ui| {
            ui.colored_label(
                theme::danger_ink(ui),
                tf("Notes can't be opened: {0}", &[why]),
            );
        });
        return;
    }
    if app.notes.is_none() {
        ui.weak(t("Notes open once AgePony is unlocked."));
        return;
    }
    if !app.lock.is_set() {
        theme::card(ui, |ui| {
            ui.weak(t(
                "Note titles are stored readable on this computer. Set an app lock in \
                 Settings to seal them; bodies are always encrypted with their own passphrase.",
            ));
        });
        ui.add_space(theme::space::SM);
    }

    match std::mem::take(&mut app.notes_ui.view) {
        NoteView::List => list(app, ui),
        NoteView::New => new_note(app, ui),
        NoteView::Locked(id) => locked(app, ui, id),
        NoteView::Open {
            id,
            title,
            body,
            passphrase,
        } => open(app, ui, id, title, body, passphrase),
    }
}

fn list(app: &mut App, ui: &mut egui::Ui) {
    app.notes_ui.view = NoteView::List;
    ui.add(
        egui::TextEdit::singleline(&mut app.notes_ui.search)
            .hint_text(t("Search titles"))
            .desired_width(280.0),
    );
    ui.add_space(theme::space::SM);
    let Some(notes) = app.notes.as_ref() else {
        return;
    };
    let rows: Vec<(String, String, String)> = notes
        .list(&app.notes_ui.search)
        .into_iter()
        .map(|n| (n.id.clone(), n.title.clone(), n.updated.clone()))
        .collect();
    let trashed: Vec<(String, String)> = notes
        .trashed()
        .iter()
        .map(|d| (d.note.id.clone(), d.note.title.clone()))
        .collect();

    if rows.is_empty() {
        ui.weak(if app.notes_ui.search.trim().is_empty() {
            t("No notes yet.")
        } else {
            t("No titles match.")
        });
    }
    let mut open_id = None;
    for (id, title, updated) in rows {
        theme::card(ui, |ui| {
            ui.horizontal(|ui| {
                ui.strong(if title.is_empty() {
                    t("Untitled")
                } else {
                    &title
                });
                ui.weak(tf("Edited {0}", &[&short_date(&updated)]));
            });
            if theme::secondary_button(ui, t("Open")).clicked() {
                open_id = Some(id.clone());
            }
        });
    }
    if let Some(id) = open_id {
        app.notes_ui.passphrase = zeroize::Zeroizing::default();
        app.notes_ui.view = NoteView::Locked(id);
    }

    if !trashed.is_empty() {
        ui.add_space(theme::space::MD);
        ui.checkbox(
            &mut app.notes_ui.show_trash,
            tf("Recently deleted ({0})", &[&trashed.len()]),
        );
        if app.notes_ui.show_trash {
            ui.weak(t("Deleted notes are removed for good after 30 days."));
            let mut action: Option<(bool, String)> = None;
            for (id, title) in trashed {
                ui.horizontal(|ui| {
                    ui.label(if title.is_empty() {
                        t("Untitled")
                    } else {
                        &title
                    });
                    if theme::secondary_button(ui, t("Restore")).clicked() {
                        action = Some((true, id.clone()));
                    }
                    if theme::secondary_button(ui, t("Delete for good")).clicked() {
                        action = Some((false, id.clone()));
                    }
                });
            }
            if let (Some((restore, id)), Some(notes)) = (action, app.notes.as_mut()) {
                let r = if restore {
                    notes.restore(&id)
                } else {
                    notes.purge(&id)
                };
                app.status = Some(match r {
                    Ok(()) if restore => t("Note restored.").to_owned(),
                    Ok(()) => t("Note deleted for good.").to_owned(),
                    Err(e) => crate::i18n::err(&e),
                });
            }
        }
    }
}

fn new_note(app: &mut App, ui: &mut egui::Ui) {
    let mut keep = true;
    theme::card(ui, |ui| {
        ui.strong(t("New note"));
        ui.add(
            egui::TextEdit::singleline(&mut app.notes_ui.new_title)
                .hint_text(t("Title (searchable, sealed under the app lock)"))
                .desired_width(f32::INFINITY),
        );
        ui.add(
            egui::TextEdit::multiline(&mut *app.notes_ui.new_body)
                .hint_text(t("Body (encrypted with this note's passphrase)"))
                .desired_rows(8)
                .desired_width(f32::INFINITY),
        );
        passphrase_pair(app, ui);
        ui.horizontal(|ui| {
            let ready = !app.notes_ui.passphrase.is_empty()
                && *app.notes_ui.passphrase == *app.notes_ui.passphrase2;
            if theme::primary_button_enabled(ui, t("Save note"), ready).clicked() {
                let pass = SecretString::from(app.notes_ui.passphrase.to_string());
                let title = app.notes_ui.new_title.clone();
                let body = app.notes_ui.new_body.clone();
                if let Some(notes) = app.notes.as_mut() {
                    match notes.create(&title, &body, &pass) {
                        Ok(_) => {
                            app.status = Some(t("Note saved.").to_owned());
                            keep = false;
                        }
                        Err(e) => app.status = Some(crate::i18n::err(&e)),
                    }
                }
            }
            if theme::secondary_button(ui, t("Cancel")).clicked() {
                keep = false;
            }
        });
    });
    if keep {
        app.notes_ui.view = NoteView::New;
    } else {
        app.notes_ui.clear_secrets();
        app.forget_text_history();
    }
}

fn passphrase_pair(app: &mut App, ui: &mut egui::Ui) {
    ui.horizontal(|ui| {
        ui.add(
            egui::TextEdit::singleline(&mut *app.notes_ui.passphrase)
                .password(true)
                .hint_text(t("Passphrase"))
                .desired_width(200.0),
        );
        ui.add(
            egui::TextEdit::singleline(&mut *app.notes_ui.passphrase2)
                .password(true)
                .hint_text(t("Again"))
                .desired_width(200.0),
        );
    });
    if !app.notes_ui.passphrase2.is_empty() && *app.notes_ui.passphrase != *app.notes_ui.passphrase2
    {
        ui.colored_label(theme::danger_ink(ui), t("The passphrases don't match."));
    }
}

fn locked(app: &mut App, ui: &mut egui::Ui, id: String) {
    let title = app
        .notes
        .as_ref()
        .and_then(|n| n.get(&id))
        .map(|n| n.title.clone());
    let Some(title) = title else {
        app.notes_ui.view = NoteView::List;
        return;
    };
    let mut next = Some(NoteView::Locked(id.clone()));
    theme::card(ui, |ui| {
        if theme::secondary_button(ui, t("Back")).clicked() {
            next = Some(NoteView::List);
        }
        ui.strong(if title.is_empty() {
            t("Untitled")
        } else {
            &title
        });
        let field = ui.add(
            egui::TextEdit::singleline(&mut *app.notes_ui.passphrase)
                .password(true)
                .hint_text(t("Passphrase"))
                .desired_width(260.0),
        );
        let enter = field.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
        ui.horizontal(|ui| {
            let can = !app.notes_ui.passphrase.is_empty();
            if (theme::primary_button_enabled(ui, t("Open"), can).clicked() || enter) && can {
                let pass = SecretString::from(app.notes_ui.passphrase.to_string());
                if let Some(notes) = app.notes.as_ref() {
                    match notes.open_body(&id, &pass) {
                        Ok(body) => {
                            next = Some(NoteView::Open {
                                id: id.clone(),
                                title: title.clone(),
                                body,
                                passphrase: std::mem::take(&mut app.notes_ui.passphrase),
                            });
                            app.status = None;
                        }
                        Err(e) => app.status = Some(crate::i18n::err(&e)),
                    }
                }
            }
            if theme::secondary_button(ui, t("Delete note")).clicked() {
                if let Some(notes) = app.notes.as_mut() {
                    app.status = Some(match notes.delete(&id) {
                        Ok(()) => t("Note moved to Recently deleted.").to_owned(),
                        Err(e) => crate::i18n::err(&e),
                    });
                }
                next = Some(NoteView::List);
            }
        });
    });
    if let Some(v) = next {
        if matches!(v, NoteView::List) {
            app.notes_ui.clear_secrets();
            app.forget_text_history();
        }
        app.notes_ui.view = v;
    }
}

fn open(
    app: &mut App,
    ui: &mut egui::Ui,
    id: String,
    mut title: String,
    mut body: zeroize::Zeroizing<String>,
    passphrase: zeroize::Zeroizing<String>,
) {
    let mut close = false;
    theme::card(ui, |ui| {
        ui.add(
            egui::TextEdit::singleline(&mut title)
                .hint_text(t("Title"))
                .desired_width(f32::INFINITY),
        );
        ui.add(
            egui::TextEdit::multiline(&mut *body)
                .desired_rows(10)
                .desired_width(f32::INFINITY),
        );
        ui.weak(t(
            "Shown here only. Cleared when you close the note, leave this screen, or AgePony locks.",
        ));
        ui.add_space(theme::space::SM);
        ui.label(t("New passphrase (leave empty to keep the current one)"));
        passphrase_pair(app, ui);
        ui.horizontal(|ui| {
            let new_ok = app.notes_ui.passphrase.is_empty()
                || *app.notes_ui.passphrase == *app.notes_ui.passphrase2;
            if theme::primary_button_enabled(ui, t("Save"), new_ok).clicked() {
                let pass = if app.notes_ui.passphrase.is_empty() {
                    SecretString::from(passphrase.to_string())
                } else {
                    SecretString::from(app.notes_ui.passphrase.to_string())
                };
                if let Some(notes) = app.notes.as_mut() {
                    match notes.update(&id, &title, &body, &pass) {
                        Ok(()) => {
                            app.status = Some(t("Note saved.").to_owned());
                            close = true;
                        }
                        Err(e) => app.status = Some(crate::i18n::err(&e)),
                    }
                }
            }
            if theme::secondary_button(ui, t("Close")).clicked() {
                close = true;
            }
        });
    });
    if close {
        app.notes_ui.clear_secrets();
        app.forget_text_history();
    } else {
        app.notes_ui.view = NoteView::Open {
            id,
            title,
            body,
            passphrase,
        };
    }
}

/// "2026-10-24" from an RFC 3339 timestamp.
fn short_date(rfc3339: &str) -> &str {
    rfc3339.get(..10).unwrap_or(rfc3339)
}
