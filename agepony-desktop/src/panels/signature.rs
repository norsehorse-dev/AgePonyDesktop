//! Signing while encrypting, and showing what a decrypted file's signature
//! turned out to be (3.0.0, P3). Shared by the Files and Text screens.

use crate::app::App;
use crate::i18n::{t, tf};
use crate::{tasks, theme};
use age::secrecy::SecretString;
use agepony_core::decrypt::SignatureCheck;
use agepony_core::signing;

/// The t("Sign with") row: none, or one of the signing keys, plus the key's
/// passphrase when it is protected.
pub fn sign_with_picker(
    app: &App,
    ui: &mut egui::Ui,
    salt: &str,
    key_id: &mut Option<String>,
    passphrase: &mut String,
) {
    let entries = app.signing_store.entries();
    if entries.is_empty() {
        ui.weak(t(
            "To sign as well, add an SSH signing key under Identities > SSHSIG.",
        ));
        return;
    }
    // Drop a selection whose key was deleted since.
    if key_id
        .as_ref()
        .is_some_and(|id| !entries.iter().any(|e| &e.id == id))
    {
        *key_id = None;
    }
    let current = key_id
        .as_ref()
        .and_then(|id| entries.iter().find(|e| &e.id == id))
        .map_or_else(
            || t("Don't sign").to_owned(),
            |e| format!("{} ({})", e.label, e.kind.label()),
        );
    ui.horizontal(|ui| {
        ui.label(t("Sign with"));
        egui::ComboBox::from_id_salt(("sign-with", salt))
            .selected_text(current)
            .show_ui(ui, |ui| {
                ui.selectable_value(key_id, None, t("Don't sign"));
                for e in entries {
                    ui.selectable_value(
                        key_id,
                        Some(e.id.clone()),
                        format!("{} ({})", e.label, e.kind.label()),
                    );
                }
            });
    });
    if let Some(entry) = key_id
        .as_ref()
        .and_then(|id| entries.iter().find(|e| &e.id == id))
    {
        if entry.encrypted {
            ui.horizontal(|ui| {
                ui.label(t("Passphrase for this signing key"));
                ui.add(
                    egui::TextEdit::singleline(passphrase)
                        .password(true)
                        .desired_width(240.0),
                );
            });
        }
        ui.weak(t(
            "The signature goes inside the encrypted file: only someone who can open it \
             sees who signed it, and plain age still opens it.",
        ));
    }
}

/// The chosen signing key for a job, or why it cannot be used.
///
/// # Errors
///
/// A protected key with no passphrase typed.
pub fn sign_key(
    app: &App,
    key_id: Option<&String>,
    passphrase: &str,
) -> Result<Option<tasks::SignKey>, String> {
    let Some(id) = key_id else {
        return Ok(None);
    };
    let Some(entry) = app.signing_store.get(id) else {
        return Ok(None);
    };
    if entry.encrypted && passphrase.is_empty() {
        return Err(tf(
            "{0} is passphrase protected. Enter its passphrase to sign.",
            &[&entry.label],
        ));
    }
    Ok(Some(tasks::SignKey {
        path: app.signing_store.path_for(entry),
        passphrase: (!passphrase.is_empty()).then(|| SecretString::from(passphrase.to_owned())),
    }))
}

/// What a signature check means once the trusted-signers list has had its say.
pub enum Judged {
    /// No signature.
    Unsigned,
    /// Valid, and from a trusted signer (or one of your own keys) whose entry
    /// accepts it.
    Trusted(String),
    /// Valid, from a trusted signer, but their allowed_signers restrictions
    /// refuse it. The name, and why.
    Refused(String, String),
    /// Valid, signer unknown: their wire blob and fingerprint.
    Unknown(Vec<u8>, String),
    /// Did not verify, or could not be read.
    Bad(String),
}

/// Judge `check` against the trusted signers and your own signing keys.
#[must_use]
pub fn judge(app: &App, check: &SignatureCheck) -> Judged {
    match check {
        SignatureCheck::Unsigned => Judged::Unsigned,
        SignatureCheck::Unreadable(why) => {
            Judged::Bad(tf("The signature can't be read: {0}", &[why]))
        }
        SignatureCheck::Checked { verdict, .. } => {
            if !verdict.valid {
                // An untouched security-key signature is accepted only from a
                // trusted signer whose entry says no-touch-required.
                if verdict.only_missing_touch() {
                    if let Some(s) = app
                        .signers
                        .matching(&verdict.signer_wire)
                        .filter(|s| s.accepts(verdict))
                    {
                        return Judged::Trusted(s.name.clone());
                    }
                }
                return Judged::Bad(match &verdict.reason {
                    Some(reason) => tf("The signature does not verify: {0}", &[reason]),
                    None => t("The signature does not verify: unknown reason").to_owned(),
                });
            }
            if let Some(own) = app
                .signing_store
                .entries()
                .iter()
                .find(|e| e.public_wire().as_deref() == Some(verdict.signer_wire.as_slice()))
            {
                return Judged::Trusted(tf("{0} (your key)", &[&own.label]));
            }
            if let Some(s) = app.signers.matching(&verdict.signer_wire) {
                return match s.refusal(verdict) {
                    None => Judged::Trusted(s.name.clone()),
                    Some(why) => Judged::Refused(s.name.clone(), why),
                };
            }
            let fp = signing::fingerprint(&verdict.signer_wire).unwrap_or_default();
            Judged::Unknown(verdict.signer_wire.clone(), fp)
        }
    }
}

/// Draw a decrypted file's signature, with a way to trust an unknown signer.
/// `salt` keeps several of these on one screen apart. `saved_as` is the name
/// the file was written under, to compare with a signed bundle's own name.
pub fn show(
    app: &mut App,
    ui: &mut egui::Ui,
    check: &SignatureCheck,
    salt: &str,
    saved_as: Option<&str>,
) {
    let judged = judge(app, check);
    if matches!(judged, Judged::Unsigned) {
        return;
    }
    let covers = match check {
        SignatureCheck::Checked { format, .. } => Some(format.covers()),
        _ => None,
    };
    theme::card(ui, |ui| {
        match &judged {
            Judged::Unsigned => {}
            Judged::Trusted(name) => {
                ui.colored_label(theme::ACCENT, tf("✓ Signed by {0}", &[name]));
            }
            Judged::Refused(name, why) => {
                ui.colored_label(
                    theme::danger_ink(ui),
                    tf("⚠ Signed by {0}, but not accepted: {1}.", &[name, why]),
                );
            }
            Judged::Unknown(_, fp) => {
                ui.colored_label(
                    theme::PQ_BADGE,
                    t("✓ Valid signature, but the signer is not in your trusted list."),
                );
                ui.add(egui::Label::new(egui::RichText::new(fp).monospace().size(11.0)).wrap());
            }
            Judged::Bad(why) => {
                ui.colored_label(theme::danger_ink(ui), format!("⚠ {why}"));
                ui.weak(t(
                    "The file was still decrypted. Don't treat it as coming from anyone in particular.",
                ));
            }
        }
        if let Some(c) = covers {
            ui.weak(c);
        }
        // A signed passphrase file records its own name. v2 signs it, so a
        // renamed file is caught here; v1 does not, which is said too.
        if let SignatureCheck::Checked { format, .. } = check {
            use agepony_core::decrypt::SignedFormat;
            let (inner, covered) = match format {
                SignedFormat::BundleV2 { name } => (Some(name), true),
                SignedFormat::BundleV1 { name } => (Some(name), false),
                _ => (None, false),
            };
            if let (Some(inner), Some(saved)) = (inner, saved_as) {
                if inner != saved {
                    let note = if covered {
                        tf(
                            "Original name inside the signed file: {0} (covered by the signature). It was saved as {1}.",
                            &[inner, &saved],
                        )
                    } else {
                        tf(
                            "Original name inside the signed file: {0} (not covered by the signature). It was saved as {1}.",
                            &[inner, &saved],
                        )
                    };
                    ui.colored_label(
                        if covered {
                            theme::PQ_BADGE
                        } else {
                            theme::ink(ui)
                        },
                        note,
                    );
                }
            }
        }
        if let Judged::Unknown(wire, _) = &judged {
            let name = app.verdict_names.entry(salt.to_owned()).or_default();
            let mut add = false;
            ui.horizontal(|ui| {
                ui.add(
                    egui::TextEdit::singleline(name)
                        .hint_text(t("A name for them, e.g. alice@example.com"))
                        .desired_width(260.0),
                );
                add = theme::primary_button_enabled(ui, t("Trust"), !name.trim().is_empty())
                    .clicked();
            });
            if add {
                let name = name.trim().to_owned();
                match app.signers.add_from_wire(
                    &name,
                    wire,
                    signing::signers::SignerSource::FromVerification,
                ) {
                    Ok(_) => {
                        app.save_signers();
                        app.verdict_names.remove(salt);
                        app.status = Some(tf("{0} added to your trusted signers.", &[&name]));
                    }
                    Err(e) => app.status = Some(crate::i18n::err(&e)),
                }
            }
        }
    });
}

/// "Hardware (P-256) · age1tag1qx…f9k2", for picker rows: the type in words,
/// then a short public string, so two same-named keys read apart (P13).
#[must_use]
pub fn recipient_detail(recipient: &str) -> String {
    let short = short_key(recipient);
    match agepony_core::recipient::parse(recipient) {
        Ok(p) => format!("{} · {short}", p.kind.label()),
        Err(_) => short,
    }
}

/// The first 12 and last 6 characters of a key string (for SSH keys, of the
/// base64 field).
#[must_use]
pub fn short_key(s: &str) -> String {
    let s = s.trim();
    let body = if s.starts_with("ssh-") {
        s.split_whitespace().nth(1).unwrap_or(s)
    } else {
        s
    };
    let chars: Vec<char> = body.chars().collect();
    if chars.len() <= 22 {
        return body.to_owned();
    }
    let head: String = chars.iter().take(12).collect();
    let tail: String = chars.iter().skip(chars.len() - 6).collect();
    format!("{head}…{tail}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn short_keys_keep_both_ends() {
        let r = "age1qyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqsxyz123";
        assert_eq!(short_key(r), "age1qyqszqgp…xyz123");
        assert_eq!(short_key("age1short"), "age1short");
        let ssh = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHPufhC9ET6WoSU5oEErYNpBN4bTw2ZUA4wiyIYIOPlU kevin";
        assert_eq!(short_key(ssh), "AAAAC3NzaC1l…YIOPlU");
    }
}
