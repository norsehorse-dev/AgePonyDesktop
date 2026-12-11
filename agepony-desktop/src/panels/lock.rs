//! The lock screen (3.0.0, P10). While it is up nothing else is drawn, no
//! files are routed and no shortcuts run.

use crate::app::App;
use crate::i18n::{t, tf};
use crate::theme;

/// Draw the lock screen.
pub fn show(app: &mut App, ui: &mut egui::Ui) {
    ui.add_space(ui.available_height() * 0.18);
    ui.vertical_centered(|ui| {
        let (mark, _) = ui.allocate_exact_size(egui::Vec2::splat(56.0), egui::Sense::hover());
        theme::draw_gradient_mark(ui.painter(), mark);
        ui.add_space(theme::space::MD);
        ui.label(
            egui::RichText::new(t("AgePony is locked"))
                .font(theme::semibold(20.0))
                .color(theme::ink(ui)),
        );
        ui.add_space(theme::space::MD);

        if let Some(why) = app.lock_broken.clone() {
            ui.colored_label(
                theme::danger_ink(ui),
                tf(
                    "The lock can't be read ({0}), so AgePony stays locked.",
                    &[&why],
                ),
            );
            ui.weak(t(
                "lock.json in AgePony's settings folder is damaged. Restore it from a backup \
                 of that folder; deleting it removes the lock.",
            ));
            return;
        }

        let is_password = app.lock.kind() == Some(agepony_core::lock::SecretKind::Password);
        let is_pin = app.lock.kind() == Some(agepony_core::lock::SecretKind::Pin);
        let input = ui.add(
            egui::TextEdit::singleline(&mut *app.lock_input)
                .password(true)
                .hint_text(if is_pin { t("PIN") } else { t("Password") })
                .desired_width(240.0)
                .horizontal_align(egui::Align::Center),
        );
        // The only field on screen: always ready to type, including straight
        // after a wrong attempt.
        if !input.has_focus() {
            input.request_focus();
        }
        let enter = input.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
        ui.add_space(theme::space::SM);
        let can = !app.lock_input.is_empty();
        if (theme::primary_button_enabled(ui, t("Unlock"), can).clicked() || enter) && can {
            app.try_unlock();
        }
        ui.add_space(theme::space::SM);
        match &app.lock_message {
            Some(msg) => {
                ui.colored_label(theme::danger_ink(ui), msg);
            }
            None => {
                ui.weak(if is_password {
                    t("Enter your password to open AgePony.")
                } else {
                    t("Enter your PIN to open AgePony.")
                });
            }
        }
    });
}
