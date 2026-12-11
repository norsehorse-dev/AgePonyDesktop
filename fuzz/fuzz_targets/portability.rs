#![no_main]
//! Key transfers, backups and receive codes (3.0.0 RC5).
//!
//! A transfer or a backup is a tar file and some JSON that another device, or
//! anyone who photographed a receive code, chose to send. Every reader on the
//! way from those bytes to "here is what it holds" has to survive anything,
//! and an identity record is only ever accepted when its public key is the
//! one its private key gives.

use agepony_core::portability as p;
use agepony_core::transfer::Invite;
use libfuzzer_sys::fuzz_target;

fn read(bundle: &p::Bundle) {
    let incoming = p::read_bundle(bundle);
    for record in &incoming.identities {
        if let Ok(p::Imported::Age { recipient, secret }) = p::import_identity(record) {
            // An accepted record is a real key pair: the recipient is the
            // one the secret gives.
            let again = p::identity_record("x", &secret, 0).expect("accepted secret re-encodes");
            match p::import_identity(&again) {
                Ok(p::Imported::Age { recipient: r, .. }) => assert_eq!(r, recipient),
                _ => panic!("an accepted key did not survive a round trip"),
            }
        }
    }
    for record in &incoming.recipients {
        if let Some(recipient) = p::recipient_string(record) {
            assert!(!recipient.contains('\n'));
        }
    }
}

fuzz_target!(|data: &[u8]| {
    if let Ok(bundle) = p::unpack_transfer(data) {
        read(&bundle);
    }
    if let Ok(backup) = p::unpack_backup(data) {
        read(&backup.keys);
        let _ = p::read_notes(&backup.notes_json);
        let _ = p::read_settings(&backup.settings_json);
    }
    if let Ok(text) = std::str::from_utf8(data) {
        // The same bytes as the JSON alone, and as a receive code.
        read(&p::Bundle {
            identities_txt: String::new(),
            ssh_keys: Vec::new(),
            metadata_json: text.to_owned(),
        });
        if let Ok(invite) = Invite::decode(text) {
            assert_eq!(Invite::decode(&invite.encode()).ok(), Some(invite));
        }
    }
});
