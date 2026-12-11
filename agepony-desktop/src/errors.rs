//! Core errors in the user's language.
//!
//! The core speaks English: its messages are also what the command line
//! prints and what tests match on. The screens show an error through
//! [`words`], which puts the ones a person is likely to meet into the
//! current language and leaves the rest as the core worded them.

use crate::i18n::{lookup, t, tf};
use agepony_core::CoreError;

/// `error` for the screen.
#[must_use]
pub fn words(error: &CoreError) -> String {
    match error {
        CoreError::Io { path, source } => tf("{0}: {1}", &[&path.display(), source]),
        CoreError::Decrypt(e) => decrypt(e),
        CoreError::InvalidRecipient(r) => tf("Not a valid age recipient: {0}", &[r]),
        CoreError::InvalidIdentity => t("Not a valid age identity.").to_owned(),
        CoreError::NoIdentities => t("No identities were found in the identity file.").to_owned(),
        CoreError::NoRecipients => t("No recipients are selected.").to_owned(),
        CoreError::MixedPostQuantum => {
            t("Post-quantum recipients cannot be combined with classical recipients.").to_owned()
        }
        CoreError::PassphraseRequired => {
            t("This identity file is protected by a passphrase.").to_owned()
        }
        CoreError::DuplicateLabel(name) if name.is_empty() => t("A name is needed.").to_owned(),
        CoreError::DuplicateLabel(name) => tf("The name \"{0}\" is already in use.", &[name]),
        CoreError::NoSuchIdentity => t("That identity no longer exists.").to_owned(),
        CoreError::Cancelled => t("Cancelled.").to_owned(),
        CoreError::UnsupportedSigningKey(why) => tf("This key cannot sign: {0}", &[why]),
        CoreError::Signing(why) => tf("Signing failed: {0}", &[&said(why)]),
        CoreError::InvalidSignature => t("Not a valid SSH signature.").to_owned(),
        CoreError::WeakRsaRecipient => {
            t("This ssh-rsa key is smaller than 2048 bits, too weak to encrypt to.").to_owned()
        }
        // The rest carry a sentence of their own. The catalog holds the ones
        // the core writes out in full; one built from parts stays as it is.
        other => said(&other.to_string()),
    }
}

fn said(message: &str) -> String {
    lookup(message).map_or_else(|| message.to_owned(), str::to_owned)
}

fn decrypt(error: &age::DecryptError) -> String {
    use age::DecryptError as E;
    match error {
        E::NoMatchingKeys => t("None of your identities can open this file.").to_owned(),
        E::DecryptionFailed => t("Wrong passphrase, or the file is damaged.").to_owned(),
        E::InvalidHeader | E::InvalidMac => {
            t("This is not an age file, or it is damaged.").to_owned()
        }
        E::KeyDecryptionFailed => t("Wrong passphrase.").to_owned(),
        E::ExcessiveWork { .. } => {
            t("This file asks for more passphrase work than this computer should spend on it.")
                .to_owned()
        }
        E::UnknownFormat => t("This file was made by a newer version of age.").to_owned(),
        other => said(&other.to_string()),
    }
}
