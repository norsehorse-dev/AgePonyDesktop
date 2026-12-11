//! Key transfer, full backup and paper backup (3.0.0 RC5), held to what the
//! phones write and read.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use age::secrecy::{ExposeSecret as _, SecretString};
use agepony_core::archive::tar;
use agepony_core::portability::{self as p, Imported, records};

const ED_KEY: &str = include_str!("fixtures/sshsig_ed25519_key");
const RSA_KEY: &str = include_str!("fixtures/sshsig_rsa_key");

fn pass(s: &str) -> SecretString {
    SecretString::from(s.to_owned())
}

fn x25519_line() -> (String, String) {
    let id = age::x25519::Identity::generate();
    (
        id.to_public().to_string(),
        id.to_string().expose_secret().to_owned(),
    )
}

fn pq_line() -> (String, String) {
    let id = agepony_core::identity::generate_pq().unwrap();
    (
        id.to_public().unwrap().to_string(),
        id.to_bech32().unwrap().to_string(),
    )
}

/// The value pinned in the Android and iOS suites for the same bytes.
#[test]
fn the_transfer_code_matches_the_phones() {
    let sealed = b"age-encryption.org/v1\n-> X25519 abc\n";
    assert_eq!(p::transfer_code(sealed), "QNED-DFQW-8WY0");
}

#[test]
fn codes_are_stable_and_formatted() {
    let (recipient, _) = pq_line();
    let code = p::confirmation_code(&recipient);
    assert_eq!(code.len(), 14);
    assert!(
        code.chars()
            .all(|c| c == '-' || "0123456789ABCDEFGHJKMNPQRSTVWXYZ".contains(c))
    );
    // The receive code carries the recipient upper-cased.
    assert_eq!(
        code,
        p::confirmation_code(&format!(" {} ", recipient.to_uppercase()))
    );

    // Armored and binary forms of one transfer give one code, CRLF and all.
    let bundle = p::Bundle {
        identities_txt: "AGE-SECRET-KEY-1TEST\n".to_owned(),
        ssh_keys: vec![],
        metadata_json: "{}".to_owned(),
    };
    let sealed = p::seal_transfer(&bundle, &recipient).unwrap();
    let mut armored = Vec::new();
    {
        use std::io::Write as _;
        let mut w =
            age::armor::ArmoredWriter::wrap_output(&mut armored, age::armor::Format::AsciiArmor)
                .unwrap();
        w.write_all(&sealed).unwrap();
        w.finish().unwrap();
    }
    let armored = String::from_utf8(armored).unwrap();
    assert_eq!(
        p::transfer_code(&sealed),
        p::transfer_code(armored.as_bytes())
    );
    assert_eq!(
        p::transfer_code(&sealed),
        p::transfer_code(armored.replace('\n', "\r\n").trim().as_bytes())
    );
    let mut changed = sealed.clone();
    changed[40] ^= 1;
    assert_ne!(p::transfer_code(&sealed), p::transfer_code(&changed));
}

#[test]
fn a_transfer_round_trips_and_only_opens_for_its_session() {
    let receiver = agepony_core::identity::generate_pq().unwrap();
    let recipient = receiver.to_public().unwrap().to_string();
    let bundle = p::Bundle {
        identities_txt: "# name: a\nAGE-SECRET-KEY-1TEST\n\n".to_owned(),
        ssh_keys: vec![
            ("my key!".to_owned(), "PEM one".to_owned()),
            ("my key?".to_owned(), "PEM two".to_owned()),
        ],
        metadata_json: r#"{"format":"agepony.com/transfer v1"}"#.to_owned(),
    };
    // The QR form of the receive code is upper case.
    let sealed = p::seal_transfer(&bundle, &recipient.to_uppercase()).unwrap();
    let opened = p::open_transfer(&sealed, &receiver).unwrap();
    assert_eq!(opened.identities_txt, bundle.identities_txt);
    assert_eq!(opened.metadata_json, bundle.metadata_json);
    // Names are made safe and kept apart.
    assert_eq!(
        opened.ssh_keys,
        vec![
            ("my_key".to_owned(), "PEM one".to_owned()),
            ("my_key-2".to_owned(), "PEM two".to_owned()),
        ]
    );

    // What plain age gives is the documented tar.
    let ids: Vec<Box<dyn age::Identity + Send + Sync>> = vec![Box::new(
        agepony_core::pq::Identity::from_bech32(&receiver.to_bech32().unwrap()).unwrap(),
    )];
    let tarball = agepony_core::decrypt::decrypt_bytes(
        &sealed,
        agepony_core::decrypt::With::Identities(&ids),
    )
    .unwrap();
    let names: Vec<String> = tar::extract(&tarball)
        .unwrap()
        .into_iter()
        .map(|e| e.name)
        .collect();
    assert_eq!(
        names,
        [
            "FORMAT",
            "identities.txt",
            "ssh/my_key",
            "ssh/my_key-2",
            "agepony.json"
        ]
    );

    let other = agepony_core::identity::generate_pq().unwrap();
    let err = p::open_transfer(&sealed, &other).unwrap_err().to_string();
    assert!(err.contains("different receive session"), "{err}");
    assert!(p::seal_transfer(&bundle, "ssh-ed25519 AAAA").is_err());
    assert!(p::seal_transfer(&bundle, "not a code").is_err());
}

#[test]
fn a_backup_reads_forgivingly_and_names_what_it_is_not() {
    let backup = p::Backup {
        keys: p::Bundle {
            identities_txt: "x".to_owned(),
            ssh_keys: vec![],
            metadata_json: "{}".to_owned(),
        },
        notes_json: r#"{"notes":[]}"#.to_owned(),
        settings_json: r#"{"armor":true}"#.to_owned(),
        newer_format: false,
    };
    let tarball = p::pack_backup(&backup).unwrap();
    assert_eq!(p::unpack_backup(&tarball).unwrap(), backup);
    let names: Vec<String> = tar::extract(&tarball)
        .unwrap()
        .into_iter()
        .map(|e| e.name)
        .collect();
    assert_eq!(
        names,
        [
            "FORMAT",
            "identities.txt",
            "agepony.json",
            "notes.json",
            "settings.json"
        ]
    );

    // A later format version, an unknown entry and missing entries: read as
    // far as it is understood.
    let future = tar::create(&[
        tar::Entry {
            name: "FORMAT".to_owned(),
            data: b"agepony.com/backup v2\n".to_vec(),
        },
        tar::Entry {
            name: "something-new.bin".to_owned(),
            data: vec![1, 2, 3],
        },
        tar::Entry {
            name: "identities.txt".to_owned(),
            data: b"ids".to_vec(),
        },
    ])
    .unwrap();
    let read = p::unpack_backup(&future).unwrap();
    assert!(read.newer_format);
    assert_eq!(read.keys.identities_txt, "ids");
    assert_eq!(read.notes_json, "");
    assert_eq!(read.settings_json, "");

    // A key transfer is named as one, both ways round.
    let transfer = p::pack_transfer(&backup.keys).unwrap();
    assert!(
        p::unpack_backup(&transfer)
            .unwrap_err()
            .to_string()
            .contains("key transfer")
    );
    assert!(
        p::unpack_transfer(&tarball)
            .unwrap_err()
            .to_string()
            .contains("full backup")
    );
    assert!(p::unpack_backup(b"not a tar").is_err());
    let no_format = tar::create(&[tar::Entry {
        name: "identities.txt".to_owned(),
        data: vec![],
    }])
    .unwrap();
    assert!(p::unpack_backup(&no_format).is_err());
    assert!(p::unpack_transfer(&no_format).is_err());
}

#[test]
fn a_sealed_backup_opens_with_its_passphrase_only() {
    let backup = p::Backup {
        keys: p::Bundle::default(),
        notes_json: String::new(),
        settings_json: "{}".to_owned(),
        newer_format: false,
    };
    let sealed = p::seal_backup(&backup, pass("a long passphrase")).unwrap();
    assert!(sealed.starts_with(b"age-encryption.org/v1\n-> scrypt "));
    assert_eq!(
        p::open_backup(&sealed, pass("a long passphrase")).unwrap(),
        backup
    );
    assert!(p::open_backup(&sealed, pass("the wrong one")).is_err());
}

#[test]
fn age_identities_convert_to_the_phones_records_and_back() {
    for (kind, (recipient, secret)) in [("x25519", x25519_line()), ("mlkem768x25519", pq_line())] {
        let record = p::identity_record(" Laptop ", &secret, 1_700_000_000_000).unwrap();
        assert_eq!(record.kind, kind);
        assert_eq!(record.name, "Laptop");
        assert_eq!(record.created_at, 1_700_000_000_000);
        // The wire form uses the phones' field names.
        let json = serde_json::to_value(&record).unwrap();
        assert_eq!(json["type"], kind);
        assert!(json["publicKeyB64"].is_string() && json["privateKeyB64"].is_string());
        assert!(json.get("pinPolicy").is_none());
        assert!(json.get("keystoreAlias").is_none());

        match p::import_identity(&record).unwrap() {
            Imported::Age {
                recipient: r,
                secret: s,
            } => {
                assert_eq!(r, recipient);
                assert_eq!(s.as_str(), secret);
            }
            _ => panic!("expected an age identity"),
        }

        // A record that claims another key's public half is refused.
        let (_, other_secret) = if kind == "x25519" {
            x25519_line()
        } else {
            pq_line()
        };
        let other = p::identity_record("x", &other_secret, 0).unwrap();
        let mut forged = record.clone();
        forged.public_key_b64 = other.public_key_b64;
        assert!(p::import_identity(&forged).is_err());
    }
    assert!(p::identity_record("x", "AGE-PLUGIN-YUBIKEY-1QQQQ", 0).is_err());
    assert!(p::identity_record("x", "not a key", 0).is_err());
}

#[test]
fn ssh_keys_convert_to_the_phones_records_and_back() {
    let ed = p::ssh_identity_record("signing", ED_KEY, 5)
        .unwrap()
        .unwrap();
    assert_eq!(ed.kind, "sshEd25519");
    let b64 = base64::engine::general_purpose::STANDARD;
    use base64::Engine as _;
    assert_eq!(b64.decode(&ed.public_key_b64).unwrap().len(), 32);
    assert_eq!(b64.decode(&ed.private_key_b64).unwrap().len(), 32);
    let Imported::Ssh { openssh } = p::import_identity(&ed).unwrap() else {
        panic!("expected an SSH key");
    };
    // The same key comes back: it signs to the same public key.
    let before = ssh_key::PrivateKey::from_openssh(ED_KEY).unwrap();
    let after = ssh_key::PrivateKey::from_openssh(openssh.as_str()).unwrap();
    assert_eq!(
        before.public_key().key_data(),
        after.public_key().key_data()
    );

    let rsa = p::ssh_identity_record("old rsa", RSA_KEY, 5)
        .unwrap()
        .unwrap();
    assert_eq!(rsa.kind, "sshRSA");
    let line = String::from_utf8(b64.decode(&rsa.public_key_b64).unwrap()).unwrap();
    assert!(line.starts_with("ssh-rsa AAAA"));
    let pem = String::from_utf8(b64.decode(&rsa.private_key_b64).unwrap()).unwrap();
    assert!(pem.starts_with("-----BEGIN OPENSSH PRIVATE KEY-----"));
    assert!(matches!(
        p::import_identity(&rsa).unwrap(),
        Imported::Ssh { .. }
    ));
    // An RSA record whose public line belongs to another key is refused.
    let mut forged = rsa.clone();
    forged.public_key_b64 = b64.encode(
        ssh_key::PrivateKey::from_openssh(ED_KEY)
            .unwrap()
            .public_key()
            .to_openssh()
            .unwrap(),
    );
    assert!(p::import_identity(&forged).is_err());

    // The post-quantum signing key has no record on the phones: ssh/ only.
    let mldsa = agepony_core::signing::mldsa::generate().unwrap();
    assert!(
        p::ssh_identity_record("pq", &mldsa.secret, 5)
            .unwrap()
            .is_none()
    );

    // A type Desktop does not hold is reported, not an error.
    let mut yubikey = ed.clone();
    yubikey.kind = "yubikeyPiv".to_owned();
    assert!(matches!(
        p::import_identity(&yubikey).unwrap(),
        Imported::Unsupported(t) if t == "yubikeyPiv"
    ));
}

#[test]
fn recipients_convert_both_ways() {
    let (x, _) = x25519_line();
    let (pq, _) = pq_line();
    let ed_line = ssh_key::PrivateKey::from_openssh(ED_KEY)
        .unwrap()
        .public_key()
        .to_openssh()
        .unwrap();
    let rsa_line = ssh_key::PrivateKey::from_openssh(RSA_KEY)
        .unwrap()
        .public_key()
        .to_openssh()
        .unwrap();
    let tag = "age1tag1qt8lw0ual6avlwmwatk888yqnmdamm7xfd0wak53ut6elz5c4swx2yqdj4e";
    for (kind, s) in [
        ("x25519", x.as_str()),
        ("mlkem768x25519", pq.as_str()),
        ("sshEd25519", ed_line.as_str()),
        ("sshRSA", rsa_line.as_str()),
        ("tag", tag),
    ] {
        let record = p::recipient_record("Friend", s, 9).unwrap();
        assert_eq!(record.kind, kind, "{s}");
        let json = serde_json::to_value(&record).unwrap();
        assert_eq!(json["type"], kind);
        assert!(json["source"].is_string());
        let back = p::recipient_string(&record).unwrap();
        // Whatever the spelling, it is the same recipient to encrypt to.
        assert_eq!(
            p::recipient_record("Friend", &back, 9)
                .unwrap()
                .public_key_b64,
            record.public_key_b64,
            "{kind}"
        );
        assert!(agepony_core::recipient::parse(&back).is_ok());
    }
    assert!(p::recipient_record("x", "not a recipient", 0).is_none());
    let mut unknown = p::recipient_record("x", &x, 0).unwrap();
    unknown.kind = "fido2Hmac".to_owned();
    assert!(p::recipient_string(&unknown).is_none());
}

/// A bundle as a phone writes it: read record by record, so one bad record
/// does not lose the others, and unknown fields are ignored.
#[test]
fn a_phones_metadata_is_read_record_by_record() {
    let (x, secret) = x25519_line();
    let good = p::identity_record("Phone key", &secret, 1).unwrap();
    let good_json = serde_json::to_string(&good).unwrap();
    let recipient = serde_json::to_string(&p::recipient_record("Ann", &x, 2).unwrap()).unwrap();
    let metadata = format!(
        r#"{{"format":"agepony.com/transfer v1","app":"AgePony Android","somethingNew":1,
            "identities":[{good_json},{{"id":"broken"}},"junk",
              {{"id":"y","name":"YubiKey","type":"yubikeyPiv","publicKeyB64":"AA==","privateKeyB64":"AA==","createdAt":3,"pinPolicy":"once","futureField":true}}],
            "recipients":[{recipient},{{"name":"no key"}}],
            "signers":[{{"id":"s","name":"Bob","keyType":"ssh-ed25519","publicKeyWireB64":"AAAA","source":"pasteKey","createdAt":4,"options":"namespaces=\"file\""}}]}}"#
    );
    let incoming = p::read_bundle(&p::Bundle {
        identities_txt: "ignored when the metadata parses".to_owned(),
        ssh_keys: vec![],
        metadata_json: metadata,
    });
    assert_eq!(incoming.app.as_deref(), Some("AgePony Android"));
    assert_eq!(incoming.identities.len(), 2);
    assert_eq!(incoming.identities[0], good);
    assert_eq!(incoming.identities[1].pin_policy.as_deref(), Some("once"));
    assert_eq!(incoming.recipients.len(), 1);
    assert_eq!(incoming.signers.len(), 1);
    assert_eq!(
        incoming.signers[0].options.as_deref(),
        Some("namespaces=\"file\"")
    );
}

#[test]
fn without_metadata_the_identity_file_and_ssh_keys_are_used() {
    let (_, a) = x25519_line();
    let (_, b) = pq_line();
    let text = format!(
        "# name: First\n# created: 2026-01-01\n{a}\n\n{}\n",
        b.to_lowercase()
    );
    for metadata in ["", "not json", "[]"] {
        let incoming = p::read_bundle(&p::Bundle {
            identities_txt: text.clone(),
            ssh_keys: vec![("id_ed25519".to_owned(), ED_KEY.to_owned())],
            metadata_json: metadata.to_owned(),
        });
        assert_eq!(incoming.identities.len(), 2, "metadata {metadata:?}");
        assert_eq!(incoming.identities[0].name, "First");
        assert_eq!(incoming.identities[1].name, "Restored key 2");
        assert_eq!(incoming.identities[1].kind, "mlkem768x25519");
        assert_eq!(incoming.ssh_keys.len(), 1);
        assert!(incoming.recipients.is_empty() && incoming.signers.is_empty());
    }
}

/// With metadata, ssh/ only adds what no record can carry.
#[test]
fn ssh_entries_beside_metadata_only_add_what_records_cannot_carry() {
    let ed = p::ssh_identity_record("ed", ED_KEY, 1).unwrap().unwrap();
    let mldsa = agepony_core::signing::mldsa::generate().unwrap();
    let metadata = p::metadata_json(vec![ed], vec![], vec![]).unwrap();
    assert!(metadata.contains(r#""app":"AgePony Desktop""#));
    let incoming = p::read_bundle(&p::Bundle {
        identities_txt: String::new(),
        ssh_keys: vec![
            ("ed".to_owned(), ED_KEY.to_owned()),
            ("pq".to_owned(), mldsa.secret.to_string()),
        ],
        metadata_json: metadata,
    });
    assert_eq!(incoming.identities.len(), 1);
    assert_eq!(incoming.ssh_keys.len(), 1);
    assert_eq!(incoming.ssh_keys[0].0, "pq");
}

/// The cases the Android suite reads notes.json and settings.json with.
#[test]
fn notes_and_settings_are_read_the_way_the_phones_read_them() {
    use base64::Engine as _;
    let b64 = base64::engine::general_purpose::STANDARD;
    let body = b64.encode(b"age-encryption.org/v1\n-> scrypt abc 18\n");
    let plain = b64.encode(b"hello");
    let notes = format!(
        r#"{{"notes":[{{"id":"x","title":7}},
            {{"id":"","title":"blank id","bodyCiphertextB64":"{body}","createdAt":1,"updatedAt":1}},
            {{"id":"plain","title":"not an age file","bodyCiphertextB64":"{plain}","createdAt":1,"updatedAt":1}},
            {{"id":"n1","title":"Good","bodyCiphertextB64":"{body}","createdAt":7000,"updatedAt":8000,"colour":"red"}},
            {{"id":"N1","title":"same id again","bodyCiphertextB64":"{body}","createdAt":1,"updatedAt":1}}]}}"#
    );
    let read = p::read_notes(&notes);
    assert_eq!(
        read,
        vec![records::Note {
            id: "n1".to_owned(),
            title: "Good".to_owned(),
            body_ciphertext_b64: body,
            created_at: 7000,
            updated_at: 8000,
        }]
    );
    assert!(p::read_notes("").is_empty());
    assert!(p::read_notes("[]").is_empty());
    assert!(p::read_notes(r#"{"notes":"none"}"#).is_empty());
    // And what Desktop writes reads back.
    assert_eq!(p::read_notes(&p::notes_json(&read).unwrap()), read);

    let s = p::read_settings(
        r#"{"language":"fr","theme":"dark","clipboardClearSeconds":30,"autoLockSeconds":"soon","armor":true,
           "encryptToSelf":"yes","scryptWorkFactor":17,"proxy":{"type":"http","host":"proxy.example","port":8080,"password":"x"},
           "alsoEncryptTo":[{"type":"x25519","publicKeyB64":"AAAA"}],"somethingNew":{"a":1}}"#,
    );
    assert_eq!(s.language.as_deref(), Some("fr"));
    assert_eq!(s.auto_lock_seconds, None);
    assert_eq!(s.armor, Some(true));
    assert_eq!(s.hide_file_name, None);
    assert_eq!(p::read_settings(""), records::Settings::default());
    assert_eq!(p::read_settings("[]"), records::Settings::default());

    // Only what is set is written, and nothing about the lock ever is.
    assert_eq!(
        p::settings_json(&records::Settings::default()).unwrap(),
        "{}"
    );
    let text = p::settings_json(&records::Settings {
        language: Some("de".to_owned()),
        auto_lock_seconds: Some(300),
        armor: Some(false),
        hide_file_name: Some(true),
    })
    .unwrap();
    assert_eq!(
        text,
        r#"{"language":"de","autoLockSeconds":300,"armor":false,"hideFileName":true}"#
    );
}

#[test]
fn a_paper_backup_is_an_armored_age_file_that_age_restores() {
    let (public, secret) = x25519_line();
    let file = p::identity_file(
        &[p::IdentityLine {
            name: "Main\nkey".to_owned(),
            public_key: public.clone(),
            secret_key: zeroize::Zeroizing::new(secret.clone()),
            created: Some("2026-12-10T00:00:00Z".to_owned()),
        }],
        true,
    );
    assert_eq!(
        file.as_str(),
        format!(
            "# name: Main key\n# created: 2026-12-10T00:00:00Z\n# public key: {public}\n{secret}\n\n"
        )
    );
    let short = p::identity_file(
        &[p::IdentityLine {
            name: String::new(),
            public_key: public,
            secret_key: zeroize::Zeroizing::new(secret.clone()),
            created: None,
        }],
        false,
    );
    assert_eq!(short.as_str(), format!("{secret}\n\n"));

    let page = p::seal_paper(&file, pass("paper passphrase")).unwrap();
    assert!(page.starts_with("-----BEGIN AGE ENCRYPTED FILE-----"));
    assert!(p::paper_is_sealed(&page));
    assert!(!p::paper_is_sealed(&file));
    // A scan often has text around the armor.
    let scanned = format!("AgePony paper backup\n\n{page}");
    let opened = p::open_paper(&scanned, pass("paper passphrase")).unwrap();
    assert_eq!(opened.as_str(), file.as_str());
    assert!(p::open_paper(&page, pass("wrong")).is_err());
    assert!(p::open_paper("no armor here", pass("x")).is_err());

    let keys = p::secret_keys(&opened);
    assert_eq!(keys.len(), 1);
    assert_eq!(keys[0].0.as_deref(), Some("Main key"));
    assert_eq!(keys[0].1.as_str(), secret);
}
