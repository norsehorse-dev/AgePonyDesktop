//! The Files screens: Encrypt (sealing) and Decrypt (opening), the AGE rail's
//! file destinations (issue #5).
//!
//! A file is still grouped by fact, not by the tab it was added under:
//! [`agepony_core::decrypt::looks_like_age_file`] checks the header, binary or
//! armored, so an age file someone renamed still opens and a text file someone
//! called `notes.age` gets sealed. What the Encrypt/Decrypt split changed is
//! only the display: Encrypt shows the seal group, Decrypt shows the open
//! group, and each names how many files are waiting under the other so a mixed
//! drop is never lost. Each group keeps its own options and its own worker;
//! "Run all" runs that group's unsettled rows, and one bad file fails its own
//! row.

use crate::app::{App, DecryptSource, FileAction, QueuedFile};
use crate::{tasks, theme};
use age::secrecy::SecretString;
use std::path::{Path, PathBuf};

/// Add files to the queue, grouping each by its header. Returns how many were
/// new; a path already queued is left alone rather than duplicated.
pub fn add_paths(app: &mut App, paths: Vec<PathBuf>) -> usize {
    let mut added = 0;
    for path in paths {
        if app.files.queue.iter().any(|q| q.path == path) {
            continue;
        }
        // A folder is always something to encrypt, whole.
        let is_dir = path.is_dir();
        let action = if !is_dir && agepony_core::decrypt::looks_like_age_file(&path) {
            FileAction::Open
        } else {
            FileAction::Seal
        };
        let size = if is_dir {
            None
        } else {
            std::fs::metadata(&path).ok().map(|m| m.len())
        };
        app.files.queue.push(QueuedFile {
            path,
            action,
            size,
            outcome: None,
            signature: None,
            note: None,
        });
        added += 1;
    }
    added
}

/// Encrypt destination: the files queued for sealing.
pub fn show_seal(app: &mut App, ui: &mut egui::Ui) {
    show_mode(app, ui, FileAction::Seal);
}

/// Decrypt destination: the files queued for opening.
pub fn show_open(app: &mut App, ui: &mut egui::Ui) {
    show_mode(app, ui, FileAction::Open);
}

/// Draw one mode's screen: its queued rows, options and worker.
fn show_mode(app: &mut App, ui: &mut egui::Ui, action: FileAction) {
    let sealing = action == FileAction::Seal;
    let n = count(app, action);
    let other = if sealing {
        FileAction::Open
    } else {
        FileAction::Seal
    };
    let other_n = count(app, other);

    let subtitle = if n == 0 {
        if sealing {
            "Choose files to seal to recipients or a passphrase. AgePony reads \
             each file, so an age file picked here is routed to Decrypt instead."
                .to_owned()
        } else {
            "Choose age files to open with an identity or a passphrase. A file \
             that is not an age file is routed to Encrypt instead."
                .to_owned()
        }
    } else {
        format!("{n} file{} queued.", if n == 1 { "" } else { "s" })
    };

    let busy = current_job(app, action).is_some_and(tasks::Running::in_flight);
    let runnable = unsettled(app, action) > 0;
    let mut want_run = false;
    let mut want_cancel = false;
    let mut want_clear = false;
    let mut want_choose = false;
    let mut want_folder = false;

    let title = if sealing { "Encrypt" } else { "Decrypt" };
    theme::screen_head(ui, title, &subtitle, |ui| {
        if busy {
            if theme::secondary_button(ui, "Cancel").clicked() {
                want_cancel = true;
            }
        } else {
            if theme::primary_button_enabled(ui, "Run all", runnable).clicked() {
                want_run = true;
            }
            if n > 0 && theme::secondary_button(ui, "Clear").clicked() {
                want_clear = true;
            }
            if theme::secondary_button(ui, "Choose files…").clicked() {
                want_choose = true;
            }
            if sealing && theme::secondary_button(ui, "Choose a folder…").clicked() {
                want_folder = true;
            }
        }
    });

    if want_cancel {
        if let Some(job) = current_job(app, action) {
            job.cancel();
        }
    }
    if want_clear {
        app.files.queue.retain(|q| q.action != action);
        if sealing {
            app.files.seal_job = None;
        } else {
            app.files.open_job = None;
        }
        app.status = None;
    }
    if want_choose {
        app.choose_files();
    }
    if want_folder {
        app.choose_folder();
    }
    if want_run {
        let ctx = ui.ctx().clone();
        if sealing {
            run_seal(app, &ctx);
        } else {
            run_open(app, &ctx);
        }
    }

    // A file lands in the group its header says it belongs to, so work added
    // under the other mode is easy to miss. Name it here.
    if other_n > 0 {
        ui.weak(format!(
            "{other_n} file{} waiting under {}.",
            if other_n == 1 { "" } else { "s" },
            if sealing { "Decrypt" } else { "Encrypt" }
        ));
        ui.add_space(theme::space::SM);
    }

    if count(app, action) == 0 {
        let hot = ui.ctx().input(|i| !i.raw.hovered_files.is_empty());
        if theme::drop_zone(ui, hot) {
            app.choose_files();
        }
        ui.add_space(theme::space::MD);
        ui.vertical_centered(|ui| {
            ui.weak(format!(
                "{cmd}O to browse · {cmd}Enter to run",
                cmd = crate::app::command_symbol()
            ));
        });
        return;
    }

    if sealing {
        seal_options(app, ui);
    } else {
        open_options(app, ui);
    }
    ui.add_space(theme::space::SM);
    rows(app, ui, action);
}

/// The worker for this action's group, if one is attached.
fn current_job(app: &App, action: FileAction) -> Option<&tasks::Running> {
    match action {
        FileAction::Seal => app.files.seal_job.as_ref(),
        FileAction::Open => app.files.open_job.as_ref(),
    }
}

/// Start whichever groups have unsettled rows and are not already running.
///
/// The two groups are independent: a validation problem on one — no recipients
/// picked, say — stops that group and reports why, while the other still runs.
pub fn run_all(app: &mut App, ctx: egui::Context) {
    run_seal(app, &ctx);
    run_open(app, &ctx);
}

fn run_seal(app: &mut App, ctx: &egui::Context) {
    if app
        .files
        .seal_job
        .as_ref()
        .is_some_and(tasks::Running::in_flight)
    {
        return;
    }
    let inputs = unsettled_paths(app, FileAction::Seal);
    if inputs.is_empty() {
        return;
    }

    let lock = if app.files.use_passphrase {
        if app.files.passphrase.is_empty() {
            app.status = Some("Enter a passphrase first.".to_owned());
            return;
        }
        tasks::Lock::Passphrase(SecretString::from(app.files.passphrase.clone()))
    } else {
        let strings = collect_recipients(app);
        if strings.is_empty() {
            app.status = Some("Pick or paste at least one recipient first.".to_owned());
            return;
        }
        match agepony_core::recipient::parse_all(&strings) {
            Ok(recipients) => tasks::Lock::Recipients(recipients),
            Err(e) => {
                app.status = Some(e.to_string());
                return;
            }
        }
    };

    let sign = match super::signature::sign_key(
        app,
        app.files.sign_key_id.as_ref(),
        &app.files.sign_passphrase,
    ) {
        Ok(s) => s,
        Err(why) => {
            app.status = Some(why);
            return;
        }
    };

    let repaint = {
        let ctx = ctx.clone();
        move || ctx.request_repaint()
    };
    app.status = None;

    let hide_name = app
        .files
        .hide_name
        .then(|| app.files.outer_name.trim().to_owned());

    // Bundling only applies to more than one file; with one it is a plain seal.
    // A folder is already an archive of its own, so a queue with one in it
    // seals each row by itself.
    let any_folder = inputs.iter().any(|p| p.is_dir());
    let job = if app.files.bundle && inputs.len() > 1 && !any_folder {
        let dir = inputs
            .first()
            .and_then(|p| p.parent())
            .map_or_else(|| std::path::PathBuf::from("."), Path::to_path_buf);
        tasks::Job::EncryptBundle {
            inputs,
            lock,
            armor: app.files.armor,
            output: dir.join("bundle.tar.age"),
            sign,
            hide_name,
        }
    } else {
        tasks::Job::Encrypt {
            inputs,
            lock,
            armor: app.files.armor,
            sign,
            hide_name,
        }
    };
    app.files.seal_job = Some(tasks::spawn(job, repaint));
}

fn run_open(app: &mut App, ctx: &egui::Context) {
    if app
        .files
        .open_job
        .as_ref()
        .is_some_and(tasks::Running::in_flight)
    {
        return;
    }
    let inputs = unsettled_paths(app, FileAction::Open);
    if inputs.is_empty() {
        return;
    }

    let identity_passphrase = (!app.files.identity_passphrase.is_empty())
        .then(|| SecretString::from(app.files.identity_passphrase.clone()));

    let unlock = match app.files.source {
        DecryptSource::Passphrase => {
            if app.files.open_passphrase.is_empty() {
                app.status = Some("Enter the file's passphrase first.".to_owned());
                return;
            }
            tasks::Unlock::Passphrase(SecretString::from(app.files.open_passphrase.clone()))
        }
        DecryptSource::Active => {
            let Some(entry) = app.store.active().cloned() else {
                app.status = Some("No active identity. Set one on the Identities tab.".to_owned());
                return;
            };
            if entry.encrypted && identity_passphrase.is_none() {
                app.status = Some(format!(
                    "{} is passphrase protected. Enter its passphrase.",
                    entry.label
                ));
                return;
            }
            tasks::Unlock::Identities {
                files: vec![app.store.path_for(&entry)],
                passphrase: identity_passphrase,
            }
        }
        DecryptSource::File => {
            if app.files.identity_files.is_empty() {
                app.status = Some("Choose an identity file first.".to_owned());
                return;
            }
            tasks::Unlock::Identities {
                files: app.files.identity_files.clone(),
                passphrase: identity_passphrase,
            }
        }
    };

    let repaint = {
        let ctx = ctx.clone();
        move || ctx.request_repaint()
    };
    app.status = None;
    app.files.open_job = Some(tasks::spawn(
        tasks::Job::Decrypt {
            inputs,
            unlock,
            unpack: app.files.unpack,
        },
        repaint,
    ));
}

// ---------------------------------------------------------------- pieces ---

fn seal_options(app: &mut App, ui: &mut egui::Ui) {
    theme::card(ui, |ui| {
        ui.horizontal(|ui| {
            ui.scope(|ui| {
                ui.set_max_width(260.0);
                let selected = usize::from(app.files.use_passphrase);
                if let Some(i) = theme::segmented(ui, &["Recipients", "Passphrase"], selected) {
                    app.files.use_passphrase = i == 1;
                }
            });
            ui.add_space(theme::space::LG);
            ui.checkbox(&mut app.files.armor, "ASCII armor");
            // Bundling only means something for more than one file.
            if count(app, FileAction::Seal) > 1 {
                ui.add_space(theme::space::LG);
                ui.checkbox(&mut app.files.bundle, "Bundle into one archive")
                    .on_hover_text("Pack all the files into a single .tar.age");
            }
        });
        ui.add_space(theme::space::SM);

        if app.files.use_passphrase {
            ui.add(
                egui::TextEdit::singleline(&mut app.files.passphrase)
                    .password(true)
                    .hint_text("Passphrase")
                    .desired_width(280.0),
            );
        } else {
            recipient_picker(app, ui);
        }

        ui.add_space(theme::space::SM);
        hide_name_options(app, ui);

        ui.add_space(theme::space::SM);
        let mut key_id = app.files.sign_key_id.take();
        let mut pass = std::mem::take(&mut app.files.sign_passphrase);
        super::signature::sign_with_picker(app, ui, "files", &mut key_id, &mut pass);
        app.files.sign_key_id = key_id;
        app.files.sign_passphrase = pass;
    });
}

/// The Hide file name switch and, while it is on, the outer name field.
fn hide_name_options(app: &mut App, ui: &mut egui::Ui) {
    ui.checkbox(&mut app.files.hide_name, "Hide file name")
        .on_hover_text(
            "Save the encrypted file under a name that gives nothing away. The real name \
             goes inside the file and comes back when it is decrypted.",
        );
    if !app.files.hide_name {
        return;
    }
    ui.horizontal(|ui| {
        ui.label("Save as");
        ui.add(
            egui::TextEdit::singleline(&mut app.files.outer_name)
                .hint_text("blank for a random name")
                .desired_width(220.0),
        );
        ui.weak(".age");
    });
    let several = count(app, FileAction::Seal) > 1 && !app.files.bundle;
    let typed = !app.files.outer_name.trim().is_empty();
    ui.weak(match (typed, several) {
        (true, true) => "Each file gets this name with a number: name-1.age, name-2.age.",
        (true, false) => "The real name is kept inside the encrypted file.",
        (false, true) => "Each file gets its own random name. The real names are kept inside.",
        (false, false) => "The file gets a random name. The real name is kept inside.",
    });
    ui.weak(
        "AgePony puts the real name back on decrypt. Plain age opens the file too, \
         under the name you see here.",
    );
}

fn recipient_picker(app: &mut App, ui: &mut egui::Ui) {
    if app.book.entries.is_empty() {
        ui.weak(
            "The recipient book is empty. Generate an identity, or add recipients \
             on the Recipients tab, or paste one below.",
        );
    } else {
        let entries: Vec<_> = app.book.sorted().into_iter().cloned().collect();
        for entry in entries {
            let mut ticked = app.files.picked.contains(&entry.name);
            ui.horizontal(|ui| {
                if ui.checkbox(&mut ticked, &entry.name).changed() {
                    if ticked {
                        app.files.picked.insert(entry.name.clone());
                    } else {
                        app.files.picked.remove(&entry.name);
                    }
                }
                if entry.is_own() {
                    theme::capsule(ui, "Yours", theme::ACCENT);
                }
                if agepony_core::recipient::parse(&entry.recipient)
                    .is_ok_and(|p| p.kind.is_post_quantum())
                {
                    ui.colored_label(theme::PQ_BADGE, "◆");
                }
                ui.weak(super::signature::recipient_detail(&entry.recipient));
                if let Some(note) = entry.note.as_deref().filter(|n| !n.trim().is_empty()) {
                    ui.weak(note);
                }
            });
        }
    }

    ui.add_space(theme::space::TIGHT);
    ui.add(
        egui::TextEdit::multiline(&mut app.files.extra)
            .hint_text("Or paste recipients, one per line: age1…, age1pq…, age1tag…, age1yubikey… or ssh-ed25519 …")
            .desired_rows(2)
            .desired_width(f32::INFINITY),
    );

    // Say what will happen before the button is pressed, including the
    // mixed-recipient rule, which is otherwise a surprise at run time.
    let strings = collect_recipients(app);
    if strings.is_empty() {
        ui.weak("No recipients selected.");
    } else {
        match agepony_core::recipient::parse_all(&strings) {
            Ok(parsed) => {
                if parsed.iter().all(|p| p.kind.is_post_quantum()) {
                    ui.colored_label(
                        theme::PQ_BADGE,
                        format!("◆ {} recipient(s), all quantum-safe", parsed.len()),
                    );
                } else {
                    ui.weak(format!("{} recipient(s)", parsed.len()));
                }
            }
            Err(e) => {
                ui.colored_label(theme::danger_ink(ui), e.to_string());
            }
        }
    }
}

fn open_options(app: &mut App, ui: &mut egui::Ui) {
    theme::card(ui, |ui| {
        const SOURCES: [(DecryptSource, &str); 3] = [
            (DecryptSource::Active, "My identity"),
            (DecryptSource::File, "Identity file"),
            (DecryptSource::Passphrase, "Passphrase"),
        ];
        ui.scope(|ui| {
            ui.set_max_width(390.0);
            let selected = SOURCES
                .iter()
                .position(|(s, _)| *s == app.files.source)
                .unwrap_or(0);
            let labels: Vec<&str> = SOURCES.iter().map(|(_, l)| *l).collect();
            if let Some(i) = theme::segmented(ui, &labels, selected) {
                if let Some((source, _)) = SOURCES.get(i) {
                    app.files.source = *source;
                }
            }
        });
        ui.add_space(theme::space::SM);

        match app.files.source {
            DecryptSource::Active => {
                let Some(entry) = app.store.active().cloned() else {
                    ui.colored_label(
                        theme::danger_ink(ui),
                        "No active identity. Generate or import one on the Identities tab.",
                    );
                    return;
                };
                ui.horizontal(|ui| {
                    ui.strong(&entry.label);
                    if entry.kind.is_post_quantum() {
                        theme::pq_badge(ui);
                    }
                });
                if entry.encrypted {
                    ui.horizontal(|ui| {
                        ui.label("Passphrase for this identity");
                        ui.add(
                            egui::TextEdit::singleline(&mut app.files.identity_passphrase)
                                .password(true)
                                .desired_width(240.0),
                        );
                    });
                }
            }
            DecryptSource::File => {
                if theme::secondary_button(ui, "Choose identity file…").clicked() {
                    if let Some(files) = rfd::FileDialog::new().pick_files() {
                        app.files.identity_files = files;
                    }
                }
                for f in &app.files.identity_files {
                    ui.weak(f.display().to_string());
                }
                let any_encrypted = app.files.identity_files.iter().any(|p| {
                    std::fs::read(p).is_ok_and(|b| agepony_core::identity::looks_encrypted(&b))
                });
                if any_encrypted {
                    ui.horizontal(|ui| {
                        ui.label("Passphrase for the identity file");
                        ui.add(
                            egui::TextEdit::singleline(&mut app.files.identity_passphrase)
                                .password(true)
                                .desired_width(240.0),
                        );
                    });
                }
            }
            DecryptSource::Passphrase => {
                ui.add(
                    egui::TextEdit::singleline(&mut app.files.open_passphrase)
                        .password(true)
                        .hint_text("Passphrase")
                        .desired_width(280.0),
                );
            }
        }
        ui.add_space(theme::space::SM);
        ui.checkbox(&mut app.files.unpack, "Unpack folders")
            .on_hover_text(
                "When a decrypted file is a folder archive, put its files in a new folder \
                 next to it. Nothing that is already there is replaced. Turn this off to \
                 keep the archive as one .tar file.",
            );
    });
}

fn rows(app: &mut App, ui: &mut egui::Ui, action: FileAction) {
    let job = match action {
        FileAction::Seal => app.files.seal_job.as_ref(),
        FileAction::Open => app.files.open_job.as_ref(),
    };
    let busy = job.is_some_and(tasks::Running::in_flight);
    let hiding = app.files.hide_name;

    let mut remove: Option<usize> = None;
    let mut reveal: Option<PathBuf> = None;
    let mut verdicts: Vec<(usize, agepony_core::decrypt::SignatureCheck, Option<String>)> =
        Vec::new();

    for (i, row) in app
        .files
        .queue
        .iter()
        .enumerate()
        .filter(|(_, q)| q.action == action)
    {
        let name = row.path.file_name().map_or_else(
            || row.path.display().to_string(),
            |n| n.to_string_lossy().into_owned(),
        );
        let (state, detail) = row_presentation(row, job, hiding);
        let glyph = match action {
            FileAction::Seal => theme::icon::LOCK,
            FileAction::Open => theme::icon::LOCK_OPEN,
        };
        let revealable = matches!(row.outcome, Some(Ok(_)));

        let response = ui
            .push_id(("files-row", i), |ui| {
                theme::queue_row(ui, glyph, &name, &detail, state, revealable)
            })
            .inner;
        // Rows in a running group keep their ×: dismissing a Queued row cannot
        // unqueue it from the worker, which owns its input list, so during a
        // run the × is simply not drawn for rows the job will still reach.
        if response.dismissed && !busy {
            remove = Some(i);
        }
        if response.opened {
            if let Some(Ok(output)) = &row.outcome {
                reveal = Some(output.clone());
            }
        }
        if let Some(note) = &row.note {
            ui.weak(note);
        }
        if let Some(check) = row.signature.as_ref().filter(|c| c.is_signed()) {
            let saved = match &row.outcome {
                Some(Ok(out)) => out.file_name().map(|n| n.to_string_lossy().into_owned()),
                _ => None,
            };
            verdicts.push((i, check.clone(), saved));
        }
        ui.add_space(theme::space::SM);
    }

    // Verdicts are drawn after the loop: trusting a signer needs `&mut App`,
    // which the row iteration holds borrowed.
    for (i, check, saved) in verdicts {
        let name = app
            .files
            .queue
            .get(i)
            .and_then(|q| q.path.file_name())
            .map_or_else(String::new, |n| n.to_string_lossy().into_owned());
        ui.weak(format!("Signature on {name}"));
        super::signature::show(app, ui, &check, &format!("file-{i}"), saved.as_deref());
        ui.add_space(theme::space::SM);
    }

    if let Some(i) = remove {
        app.files.queue.remove(i);
    }
    if let Some(output) = reveal {
        tasks::reveal(&output);
    }
}

/// A row's display state and detail line, derived from its stored outcome and
/// whatever the group's job says about it right now.
fn row_presentation(
    row: &QueuedFile,
    job: Option<&tasks::Running>,
    hiding: bool,
) -> (theme::RowState, String) {
    match &row.outcome {
        Some(Ok(output)) => {
            let name = output.file_name().map_or_else(
                || output.display().to_string(),
                |n| n.to_string_lossy().into_owned(),
            );
            (theme::RowState::Done, format!("→ {name}"))
        }
        Some(Err(why)) => (theme::RowState::Failed, why.clone()),
        None => {
            if let Some(job) = job {
                if job.current.as_deref() == Some(row.path.as_path()) {
                    return (
                        theme::RowState::Running(job.file_progress),
                        pending_detail(row, hiding),
                    );
                }
                if let Some(done) = job.done.iter().find(|o| o.input == row.path) {
                    let name = done.output.file_name().map_or_else(
                        || done.output.display().to_string(),
                        |n| n.to_string_lossy().into_owned(),
                    );
                    return (theme::RowState::Done, format!("→ {name}"));
                }
                if let Some((_, why)) = job.failed.iter().find(|(p, _)| *p == row.path) {
                    return (theme::RowState::Failed, why.clone());
                }
            }
            (theme::RowState::Queued, pending_detail(row, hiding))
        }
    }
}

/// "4.2 MB → report.pdf.age", before anything has run. With Hide file name
/// on, the output's name is not the input's, and a random one is not known
/// until the file is written.
fn pending_detail(row: &QueuedFile, hiding: bool) -> String {
    let target = match row.action {
        FileAction::Seal if hiding => "a file with its name hidden".to_owned(),
        FileAction::Seal if row.path.is_dir() => {
            let mut n = row.path.file_name().map_or_else(
                || row.path.display().to_string(),
                |n| n.to_string_lossy().into_owned(),
            );
            n.push_str(".tar.age");
            return format!("folder → {n}");
        }
        FileAction::Seal => {
            let mut n = row.path.file_name().map_or_else(
                || row.path.display().to_string(),
                |n| n.to_string_lossy().into_owned(),
            );
            n.push_str(".age");
            n
        }
        FileAction::Open => {
            let out = agepony_core::decrypt::default_output_path(&row.path);
            out.file_name().map_or_else(
                || out.display().to_string(),
                |n| n.to_string_lossy().into_owned(),
            )
        }
    };
    match row.size {
        Some(bytes) => format!("{} → {target}", human_size(bytes)),
        None => format!("→ {target}"),
    }
}

/// Bytes as people read them. Binary units, one decimal above KB.
#[must_use]
pub fn human_size(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    if bytes < 1024 {
        return format!("{bytes} B");
    }
    #[allow(clippy::cast_precision_loss)]
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    format!("{value:.1} {}", UNITS[unit])
}

fn count(app: &App, action: FileAction) -> usize {
    app.files
        .queue
        .iter()
        .filter(|q| q.action == action)
        .count()
}

fn unsettled(app: &App, action: FileAction) -> usize {
    app.files
        .queue
        .iter()
        .filter(|q| q.action == action && q.outcome.is_none())
        .count()
}

fn unsettled_paths(app: &App, action: FileAction) -> Vec<PathBuf> {
    app.files
        .queue
        .iter()
        .filter(|q| q.action == action && q.outcome.is_none())
        .map(|q| q.path.clone())
        .collect()
}

fn collect_recipients(app: &App) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for name in &app.files.picked {
        if let Some(entry) = app.book.entries.iter().find(|e| &e.name == name) {
            out.push(entry.recipient.clone());
        }
    }
    out.extend(
        app.files
            .extra
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .map(str::to_owned),
    );
    out.sort();
    out.dedup();
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sizes_read_like_a_person_wrote_them() {
        assert_eq!(human_size(0), "0 B");
        assert_eq!(human_size(1023), "1023 B");
        assert_eq!(human_size(1024), "1.0 KiB");
        assert_eq!(human_size(4_400_000), "4.2 MiB");
        assert_eq!(human_size(1_500_000_000), "1.4 GiB");
    }

    #[test]
    fn the_pending_detail_states_the_output_before_anything_runs() {
        let seal = QueuedFile {
            path: PathBuf::from("/tmp/report.pdf"),
            action: FileAction::Seal,
            size: Some(4_400_000),
            outcome: None,
            signature: None,
            note: None,
        };
        assert_eq!(pending_detail(&seal, false), "4.2 MiB → report.pdf.age");
        assert_eq!(
            pending_detail(&seal, true),
            "4.2 MiB → a file with its name hidden"
        );

        let open = QueuedFile {
            path: PathBuf::from("/tmp/report.pdf.age"),
            action: FileAction::Open,
            size: None,
            outcome: None,
            signature: None,
            note: None,
        };
        assert_eq!(pending_detail(&open, false), "→ report.pdf");
        assert_eq!(pending_detail(&open, true), "→ report.pdf");
    }
}
